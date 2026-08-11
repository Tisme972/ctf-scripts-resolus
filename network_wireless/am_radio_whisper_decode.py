#!/usr/bin/env python3
"""
am_radio_whisper_decode.py

Contexte : enregistrement d'une transmission radio AM
contenant un message parlé à voix humaine, noyé dans du bruit RF. Approche :
traitement du signal (démodulation/filtrage basique avec NumPy/SciPy) puis
reconnaissance vocale (Whisper) pour transcrire le message prononcé.

Usage:
    pip install openai-whisper numpy scipy
    python3 am_radio_whisper_decode.py recording.wav
"""
import sys

import numpy as np
from scipy.io import wavfile
from scipy.signal import butter, filtfilt


def bandpass_filter(signal: np.ndarray, samplerate: int,
                     low_hz: float = 300, high_hz: float = 3400) -> np.ndarray:
    """Filtre passe-bande centré sur la bande vocale (300-3400 Hz), utile
    pour nettoyer le bruit RF autour d'une transmission AM démodulée."""
    nyquist = samplerate / 2
    b, a = butter(4, [low_hz / nyquist, high_hz / nyquist], btype="band")
    return filtfilt(b, a, signal)


def preprocess_and_export(input_wav: str, output_wav: str = "cleaned.wav"):
    samplerate, data = wavfile.read(input_wav)
    if data.ndim > 1:
        data = data.mean(axis=1)  # mono
    data = data.astype(np.float64)

    filtered = bandpass_filter(data, samplerate)

    # Normalisation avant export
    filtered = filtered / np.max(np.abs(filtered)) * 32767
    wavfile.write(output_wav, samplerate, filtered.astype(np.int16))
    return output_wav


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <recording.wav>", file=sys.stderr)
        sys.exit(1)

    cleaned_path = preprocess_and_export(sys.argv[1])
    print(f"[*] Fichier nettoyé : {cleaned_path}")
    print("[*] Transcription avec Whisper :")

    import whisper
    model = whisper.load_model("base")
    result = model.transcribe(cleaned_path, language="fr")
    print(f"\n[+] Transcription : {result['text']}")
