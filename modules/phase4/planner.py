"""Supported local recipes and their required inputs."""


def prepare(name, slots):
    if not isinstance(name, str) or not isinstance(slots, dict):
        raise ValueError("invalid_recipe")
    if name in ("remember", "recall", "classify"):
        text = slots.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > 8192:
            raise ValueError("invalid_text")
        return {"text": text.strip()}
    if name == "draft_email":
        limits = {"to": 1024, "subject": 1024, "body": 200000}
        result = {}
        for key, limit in limits.items():
            value = slots.get(key, "")
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError("invalid_draft")
            result[key] = value
        return result
    if name == "draft_event":
        limits = {"title": 1000, "start": 64, "end": 64}
        result = {}
        for key, limit in limits.items():
            value = slots.get(key)
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError("invalid_event")
            result[key] = value
        return result
    if name == "memory_summary":
        return {}
    raise ValueError("unknown_recipe")
