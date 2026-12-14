#!/data/data/com.termux/files/usr/bin/bash
set -e

pkg update && pkg upgrade -y
pkg install -y git python python-pip python-pillow python-numpy portaudio tur-repo

python --version
python -m pip install --upgrade pip setuptools wheel
python -m pip install --break-system-packages -r requirements.txt
python -m pip install --break-system-packages pyrogram tgcrypto instagrapi sounddevice

if [ -f "smm_bot_4.py" ]; then
  python smm_bot_4.py
elif [ -f "smm_bot_3.py" ]; then
  python smm_bot_3.py
else
  ls -la
fi