import asyncio
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify


async def detect_activity(arguments: dict) -> Any:
    audio_path = arguments.get("audio_path")
    if not audio_path:
        raise ValueError("audio_path required")
    return {
        "speech_detected": False,
        "segments": [],
        "total_speech_duration": 0.0,
        "total_silence_duration": 0.0,
        "note": "VAD not implemented",
    }


async def detect_stream(arguments: dict) -> Any:
    return {
        "speech_detected": False,
        "segments": [],
        "error": "VAD streaming not implemented",
    }


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="voice.vad.detect",
            description="Detect voice activity in audio file (stub)",
            input_schema={
                "type": "object",
                "properties": {
                    "audio_path": {"type": "string"},
                    "threshold": {"type": "number", "default": 0.5},
                },
                "required": ["audio_path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "speech_detected": {"type": "boolean"},
                    "segments": {"type": "array"},
                    "total_speech_duration": {"type": "number"},
                    "total_silence_duration": {"type": "number"},
                    "note": {"type": "string"},
                },
            },
            permissions=["voice.vad"],
            risk="low",
            executor=detect_activity,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="voice.vad.detect_stream",
            description="Detect voice activity in audio stream (stub)",
            input_schema={
                "type": "object",
                "properties": {
                    "stream_id": {"type": "string"},
                    "threshold": {"type": "number", "default": 0.5},
                },
                "required": ["stream_id"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "speech_detected": {"type": "boolean"},
                    "segments": {"type": "array"},
                    "error": {"type": ["string", "null"]},
                },
            },
            permissions=["voice.vad"],
            risk="low",
            executor=detect_stream,
            idempotent=False,
        )
    )
