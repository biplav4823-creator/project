import asyncio
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify


async def transcribe(arguments: dict) -> Any:
    audio_path = arguments.get("audio_path")
    if not audio_path:
        raise ValueError("audio_path required")
    return {
        "text": "",
        "language": arguments.get("language", "en"),
        "duration": 0.0,
        "confidence": 0.0,
        "note": "STT transcription not implemented",
    }


async def transcribe_stream(arguments: dict) -> Any:
    return {"error": "STT streaming not implemented", "text": ""}


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="voice.stt.transcribe",
            description="Transcribe audio file to text (stub)",
            input_schema={
                "type": "object",
                "properties": {
                    "audio_path": {"type": "string"},
                    "language": {"type": "string", "default": "en"},
                },
                "required": ["audio_path"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "language": {"type": "string"},
                    "duration": {"type": "number"},
                    "confidence": {"type": "number"},
                    "note": {"type": "string"},
                },
            },
            permissions=["voice.stt"],
            risk="low",
            executor=transcribe,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="voice.stt.transcribe_stream",
            description="Transcribe audio stream to text (stub)",
            input_schema={
                "type": "object",
                "properties": {"stream_id": {"type": "string"}},
                "required": ["stream_id"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "error": {"type": ["string", "null"]},
                },
            },
            permissions=["voice.stt"],
            risk="low",
            executor=transcribe_stream,
            idempotent=False,
        )
    )
