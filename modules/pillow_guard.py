"""Runtime mitigation for Pillow ImageMath integer division overflow.

Pillow advisories GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940 affect Pillow
through 13.0.0: a mode-``I`` image containing ``INT32_MIN`` divided or
modulo by ``-1`` can trap in the C helper. JARVIS does not use ImageMath,
but wrapping its public entry points to promote mode-``I`` operands to
float mode removes the trap if any future path ever calls it.
"""
from __future__ import annotations


def harden_imagemath() -> bool:
    """Install idempotent float-promotion guards on PIL.ImageMath."""
    try:
        from PIL import Image, ImageMath
    except Exception:
        return False
    if getattr(ImageMath, "_jarvis_int32_guard", False):
        return True

    def _coerce_kwargs(kwargs):
        safe = {}
        for key, value in kwargs.items():
            if isinstance(value, Image.Image) and value.mode == "I":
                try:
                    safe[key] = value.convert("F")
                    continue
                except Exception:
                    safe[key] = value
                    continue
            safe[key] = value
        return safe

    original_lambda = getattr(ImageMath, "lambda_eval", None)
    original_unsafe = getattr(ImageMath, "unsafe_eval", None)
    original_eval = getattr(ImageMath, "eval", None)

    if callable(original_lambda):
        def lambda_eval(expression, **kw):
            return original_lambda(expression, **_coerce_kwargs(kw))

        ImageMath.lambda_eval = lambda_eval
    if callable(original_unsafe):
        def unsafe_eval(expression, **kw):
            return original_unsafe(expression, **_coerce_kwargs(kw))

        ImageMath.unsafe_eval = unsafe_eval
    if callable(original_eval):
        def eval_expr(expression, *args, **kw):
            return original_eval(expression, *args, **_coerce_kwargs(kw))

        ImageMath.eval = eval_expr
    ImageMath._jarvis_int32_guard = True
    return True


__all__ = ["harden_imagemath"]
