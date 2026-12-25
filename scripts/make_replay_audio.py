#!/usr/bin/env python3
"""Generate the replay stand-in narration files with a digital male voice (OpenAI TTS, voice "onyx").

These files stand in for SN84 Soren audio in replay mode and are labeled that way in the UI.
Needs OPENAI_API_KEY in the environment. Does not call any Bittensor subnet.

Usage: python3 scripts/make_replay_audio.py
"""
import json, os, sys, urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIX = os.path.join(ROOT, "fixtures", "subnets")


def narration(preset):
    b = json.loads(json.load(open(os.path.join(FIX, preset, "sn64_synthesis.json")))["choices"][0]["message"]["content"])
    text = b["title"] + ". " + b["summary"] + " " + " ".join(b["key_points"][:3])
    import re
    return re.sub(r"\s+", " ", re.sub(r"\[\d+\]", "", text)).strip()


def tts(text, out):
    body = json.dumps({"model": "gpt-4o-mini-tts", "voice": "onyx", "input": text, "response_format": "mp3"}).encode()
    req = urllib.request.Request("https://api.openai.com/v1/audio/speech", data=body, headers={
        "Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req, timeout=300)
    except urllib.error.HTTPError as e:
        if e.code in (400, 404):
            body = json.dumps({"model": "tts-1-hd", "voice": "onyx", "input": text, "response_format": "mp3"}).encode()
            req = urllib.request.Request("https://api.openai.com/v1/audio/speech", data=body, headers={
                "Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"})
            r = urllib.request.urlopen(req, timeout=300)
        else:
            raise
    data = r.read()
    open(out, "wb").write(data)
    print(out, len(data), "bytes")


if __name__ == "__main__":
    for preset in ["services", "payments", "injection"]:
        text = narration(preset)
        print(preset, "->", text[:90], "...")
        tts(text, os.path.join(FIX, preset, "sn84_speech.mp3"))
