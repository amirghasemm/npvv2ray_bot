import base64
import json
import queue
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from npvbot import collector, links
from npvbot.bot import MAX_PASS_ATTEMPTS, PENDING_MAX, Bot
from npvbot.server import make_handler
from npvbot.telegram import split_text
from tests.test_npvs_recovery import make_v1_passphrase_file

VLESS = "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls"


class FakeApi:
    def __init__(self, ok=True):
        self.ok, self.sent, self.docs, self.files = ok, [], [], {}

    def send(self, chat, text, **extra):
        self.sent.append(text)
        return self.ok

    def send_document(self, chat, name, content, caption=""):
        self.docs.append((name, content, caption))
        return True

    def call(self, method, params=None, **kwargs):
        return {}

    def download(self, file_id, limit):
        return self.files[file_id]


def msg(text="", user=1, **extra):
    return {"message": {"message_id": 5, "from": {"id": user},
                        "chat": {"id": user, "type": "private"}, "text": text, **extra}}


def page(channel, ids, text=""):
    return "".join(
        f'<div data-post="{channel}/{i}"><div class="tgme_widget_message_text js">{text}</div>'
        f'<a class="tgme_widget_message_document_wrap"><div class="tgme_widget_message_document_title" dir="auto">'
        f'f{i}.npvt</div><div class="tgme_widget_message_document_extra">{i} KB</div></a>'
        f'<time datetime="2026-01-01T00:{i % 60:02d}:00+00:00"></time></div>' for i in ids)


class BotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.api = FakeApi()
        self.bot = Bot(self.api, Path(self.temp.name))

    def send_locked(self, user=1):
        self.api.files["x"] = make_v1_passphrase_file()
        self.bot.handle(msg(user=user, document={"file_id": "x", "file_name": "a.npvs"}))

    def test_password_attempts_and_limits(self):
        self.send_locked()
        for _ in range(MAX_PASS_ATTEMPTS):
            self.bot.handle(msg("/pass wrong"))
        self.assertNotIn(1, self.bot.pending)
        for user in range(PENDING_MAX + 2):
            self.send_locked(user)
        self.assertEqual(len(self.bot.pending), PENDING_MAX)

    def test_plain_link_builds_config(self):
        self.bot.handle(msg(VLESS))
        config = json.loads(self.api.docs[0][1])
        self.assertEqual(config["inbounds"][0]["listen"], "127.0.0.1")

    def test_allow_list(self):
        Bot(self.api, Path(self.temp.name), {7}).handle(msg("/help"))
        self.assertEqual(self.api.sent, [])

    def test_words_do_not_open_the_lan(self):
        c = links.build_config_from_text(VLESS, "پورت 2000")
        self.assertEqual(c["inbounds"][0]["listen"], "127.0.0.1")
        c = links.build_config_from_text(VLESS, "please read")
        self.assertNotIn("ads", json.dumps(c["routing"]))

    def test_options_and_several_links_on_one_line(self):
        found, rest = links.split_links(f"{VLESS} پورت 2080")
        self.assertEqual((found, rest), ([VLESS], "پورت 2080"))
        found, rest = links.split_links(f"{VLESS}#My Server پورت 2080 {VLESS}")
        self.assertEqual((found, rest), ([f"{VLESS}#My Server", VLESS], "پورت 2080"))

    def test_bad_port_is_reported_not_crashed(self):
        self.bot.handle(msg("vless://11111111-1111@a.com:99999"))
        self.assertIn("ساخت کانفیگ ممکن نشد", self.api.sent[0])

    def test_urlsafe_shadowsocks_and_splithttp(self):
        user = base64.urlsafe_b64encode(b"aes-256-gcm:>>>???").decode().rstrip("=")
        ob = links.parse_single_link(f"ss://{user}@1.2.3.4:80")
        self.assertEqual(ob["settings"]["password"], ">>>???")
        ob = links.parse_single_link(VLESS + "&type=splithttp")
        self.assertEqual(ob["streamSettings"]["network"], "xhttp")

    def test_split_text(self):
        chunks = split_text("a" * 9000 + "\nb")
        self.assertTrue(all(len(c) <= 3900 for c in chunks))
        self.assertEqual("".join(chunks).replace("\n", ""), "a" * 9000 + "b")


@mock.patch.object(collector, "PAUSE", 0)
class CollectorTests(unittest.TestCase):
    def test_blocked_words(self):
        blocked = collector.blocked_keywords()
        self.assertTrue(collector.is_blocked("شاه_1.npvt", blocked))
        self.assertFalse(collector.is_blocked("شاهین.npvt", blocked))

    def test_overflow_stays_queued_and_failed_send_is_retried(self):
        state = collector.load_state(Path("/nonexistent"))
        with mock.patch.object(collector, "fetch", return_value=page("chan1", range(1, 16))):
            collector.update_queue(state, ["chan1"], [])
        first = collector.peek(state, 10)
        self.assertEqual(len(collector.peek(state, 10)), 10)  # not sent yet
        collector.mark_sent(state, first)
        self.assertEqual(len(state["queue"]), 5)

    def test_failed_later_page_keeps_checkpoint(self):
        with mock.patch.object(collector, "fetch", side_effect=[page("chan1", [30]), OSError()]):
            blocks, checkpoint = collector.scan("chan1", 10)
        self.assertEqual((len(blocks), checkpoint), (1, 10))

    def test_links_and_channel_names(self):
        with mock.patch.object(collector, "fetch", return_value=page("chan1", [1], f"hi<br/>{VLESS}&amp;x=1")):
            found, invalid = collector.collect_links(["chan1"])
        self.assertEqual((found, invalid), ([VLESS + "&x=1"], []))
        self.assertEqual(collector.channel_name("https://t.me/s/My_chan/5"), "My_chan")

    def test_collect_command_end_to_end(self):
        with tempfile.TemporaryDirectory() as temp:
            api = FakeApi()
            bot = Bot(api, Path(temp))
            with mock.patch.object(collector, "fetch", return_value=page("chan1", [1, 2])):
                bot.handle(msg("/collect @chan1"))
                for _ in range(100):
                    if not bot.collecting.locked():
                        break
                    time.sleep(0.05)
            self.assertIn("f2.npvt", api.sent[-1])
            self.assertEqual(len(collector.load_state(bot.state_path(1))["seen"]), 2)


class WebhookTests(unittest.TestCase):
    def test_secret_queue_and_health(self):
        jobs = queue.Queue(maxsize=1)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(jobs, "s" * 20))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def post(secret):
            request = urllib.request.Request(
                base + "/telegram-webhook", data=b'{"update_id":1}',
                headers={"X-Telegram-Bot-Api-Secret-Token": secret})
            try:
                return opener.open(request, timeout=5).status
            except urllib.error.HTTPError as exc:
                return exc.code

        self.assertEqual(opener.open(base, timeout=5).status, 200)
        self.assertEqual(post("wrong"), 403)
        self.assertEqual(post("s" * 20), 200)
        self.assertEqual(post("s" * 20), 503)  # queue full
