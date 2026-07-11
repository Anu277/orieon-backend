"""Shared free-text moderation checks: disposable-email domains + profanity/hate-speech.

Used by contact.py, notify.py, and feedback.py — previously three copies of the
same two try/except blocks.
"""

import os

from fastapi import HTTPException

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def reject_disposable_email(email: str) -> None:
    """Raises HTTPException(422) if the email's domain is a known disposable/temp provider."""
    try:
        domains_file = os.path.join(_STATIC_DIR, "disposable_domains.txt")
        disposable = set(open(domains_file, encoding="utf-8").read().splitlines())
        if email.split("@")[-1].lower() in disposable:
            raise HTTPException(status_code=422, detail="Disposable or temporary email addresses are not accepted.")
    except HTTPException:
        raise
    except Exception:
        pass


def reject_profanity_or_hate(text: str) -> None:
    """Raises HTTPException(422, 'junk_message') if text fails hate-speech or profanity checks."""
    try:
        import valx
        if valx.detect_hate_speech(text)[0] != "No Hate and Offensive Speech":
            raise HTTPException(422, "junk_message")
        if valx.detect_profanity(text):
            raise HTTPException(422, "junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

    try:
        from better_profanity import profanity as _prof
        _prof.load_censor_words()
        extra = os.path.join(_STATIC_DIR, "extra_profanity.txt")
        if os.path.exists(extra):
            _prof.add_censor_words(open(extra, encoding="utf-8").read().splitlines())
        if _prof.contains_profanity(text):
            raise HTTPException(422, "junk_message")
    except HTTPException:
        raise
    except Exception:
        pass
