import asyncio
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify


async def synthesize(arguments: dict) -> Any:
    voice = arguments.get("voice", "default")
    return {
        "audio_path": "",
        "duration": 0.0,
        "voice": voice,
        "sample_rate": 0,
        "format": "",
        "note": "TTS not implemented",
    }


async def synthesize_stream(arguments: dict) -> Any:
    return {"error": "TTS streaming not implemented", "audio_path": ""}


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="voice.tts.synthesize",
            description="Synthesize text to audio (stub)",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "voice": {"type": "string", "default": "default"},
                    "output_path": {"type": "string"},
                },
                "required": ["text"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "audio_path": {"type": "string"},
                    "duration": {"type": "number"},
                    "voice": {"type": "string"},
                    "sample_rate": {"type": "integer"},
                    "format": {"type": "string"},
                    "note": {"type": "string"},
                },
            },
            permissions=["voice.tts"],
            risk="low",
            executor=synthesize,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="voice.tts.synthesize_stream",
            description="Synthesize text to audio stream (stub)",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "stream_id": {"type": "string"},
                },
                "required": ["text", "stream_id"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "audio_path": {"type": "string"},
                    "error": {"type": ["string", "null"]},
                },
            },
            permissions=["voice.tts"],
            risk="low",
            executor=synthesize_stream,
            idempotent=False,
        )
    )
