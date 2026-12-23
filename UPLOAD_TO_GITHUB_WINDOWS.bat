@echo off
setlocal
cd /d "%~dp0"

echo ================================================
echo   Publish NPV Telegram Bot to GitHub
echo ================================================
echo.

where git >nul 2>nul
if errorlevel 1 (
  echo Git was not found.
  echo Install Git for Windows from https://git-scm.com/download/win
  echo Then run this file again.
  pause
  exit /b 1
)

echo First create an EMPTY repository on GitHub.
echo Do not add a README, license, or .gitignore on GitHub.
echo.
set /p REPO_URL=Paste the repository URL (HTTPS or SSH): 
if "%REPO_URL%"=="" (
  echo No repository URL was entered.
  pause
  exit /b 1
)

echo.
if not exist ".git" (
  git init
  if errorlevel 1 goto failed
)

git branch -M main
git add -A
if errorlevel 1 goto failed

git rev-parse --verify HEAD >nul 2>nul
if errorlevel 1 (
  git commit -m "Initial project upload"
) else (
  git diff --cached --quiet
  if errorlevel 1 git commit -m "Update project"
)
if errorlevel 1 goto failed

git remote get-url origin >nul 2>nul
if errorlevel 1 (
  git remote add origin "%REPO_URL%"
) else (
  git remote set-url origin "%REPO_URL%"
)
if errorlevel 1 goto failed

echo.
echo Pushing project to GitHub...
git push -u origin main
if errorlevel 1 goto failed

echo.
echo Upload completed successfully.
echo Open your repository on GitHub and check the files.
pause
exit /b 0

:failed
echo.
echo Upload did not complete. Read the Git error shown above.
echo If Git asks for your identity, run:
echo   git config --global user.name "Your Name"
echo   git config --global user.email "you@example.com"
echo Never paste your Telegram bot token into Git or GitHub.
pause
exit /b 1
