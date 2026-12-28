import json
import unittest

from npvbot import collector, links
from npvbot.bot import Bot
from npvbot.telegram import split_text
from tests.test_bot import FakeApi, msg

UUID = "11111111-1111-1111-1111-111111111111"
TLS = f"vless://{UUID}@a.example.com:443?security=tls"


class RegressionTests(unittest.TestCase):
    def test_current_xray_shape(self):
        config = links.build_v2ray_config([TLS + "&allowInsecure=1", f"vless://{UUID}@8.8.8.8:80"])
        text = links.config_to_json(config)
        self.assertNotIn("vnext", text)
        self.assertNotIn("allowInsecure", text)
        self.assertEqual(len(config["_skipped"]), 1)  # no TLS on a public address
        self.assertNotIn("balancers", config["routing"])

    def test_several_servers_get_a_balancer(self):
        config = links.build_v2ray_config([TLS, TLS.replace("a.ex", "b.ex")])
        self.assertEqual(config["routing"]["balancers"][0]["strategy"]["type"], "leastPing")

    def test_trojan_password_with_colon(self):
        ob = links.parse_single_link("trojan://pa:ss@t.example.com:443")
        self.assertEqual(ob["settings"]["password"], "pa:ss")

    def test_quoted_post_cannot_change_options(self):
        api = FakeApi()
        Bot(api, None).handle(msg(TLS + "\nfree LAN config 0.0.0.0"))
        self.assertEqual(json.loads(api.docs[0][1])["inbounds"][0]["listen"], "127.0.0.1")

    def test_options_with_reply(self):
        api = FakeApi()
        Bot(api, None).handle(msg("/config 0.0.0.0", reply_to_message={"text": TLS}))
        self.assertEqual(json.loads(api.docs[0][1])["inbounds"][0]["listen"], "0.0.0.0")

    def test_id_works_for_strangers_and_groups_stay_quiet(self):
        api = FakeApi()
        Bot(api, None, {99}).handle(msg("/id", user=5))
        self.assertIn("5", api.sent[0])
        update = msg("hello")
        update["message"]["chat"]["type"] = "group"
        Bot(api, None).handle(update)
        self.assertEqual(len(api.sent), 1)

    def test_same_server_different_name_is_one(self):
        self.assertEqual(collector._server_key(TLS + "#one"), collector._server_key(TLS + "#two"))

    def test_old_posts(self):
        self.assertTrue(collector._too_old("2020-01-01T00:00:00+00:00", 3))
        self.assertFalse(collector._too_old("2020-01-01T00:00:00+00:00", 0))

    def test_emoji_chunks_fit_telegram(self):
        for chunk in split_text("🔥" * 5000):
            self.assertLessEqual(len(chunk.encode("utf-16-le")) // 2, 4096)


if __name__ == "__main__":
    unittest.main()
