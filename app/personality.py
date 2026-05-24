"""
Personality-based message templates for notifications.
Used when sending notifications to users — matches their chosen personality.
"""

VALID_PERSONALITIES = {'friendly', 'genz', 'hype', 'witty', 'chill'}

# Backend notification templates — keyed by (personality, message_key)
# {date} is replaced at runtime

MESSAGES: dict[str, dict[str, str]] = {
    "friendly": {
        "welcome_title": "Welcome to Orieon!",
        "welcome_body": "You're all set. Drop any video to get started — everything runs offline on your machine.",
        "trial_title": "All Pro features are yours — for free",
        "trial_body_months": "Everything is unlocked for you — {months} months free from today, till {date}. No strings attached.",
        "trial_body_until": "Everything is unlocked for free till {date}. After that, a paid plan will be needed to continue.",
        "trial_body_forever": "All Pro features are free with no time limit. Everything is unlocked for you.",
        "extended_title": "Your free plan got extended!",
        "extended_body": "You now have {remaining} remaining — free till {date}. All Pro features stay unlocked.",
        "extended_body_forever": "Your Pro features are now free with no time limit. Everything is unlocked.",
        "review_thanks_title": "Thank you for your review!",
        "review_thanks_body": "We appreciate your {rating}-star review. Your feedback helps us make Orieon better.",
        "plan_change_title": "Free plan updated",
        "plan_change_body_months": "New signups now get {months} months of Pro features for free.",
        "plan_change_body_until": "All Pro features are free for everyone till {date}.",
        "plan_change_body_forever": "Orieon is now free forever with all Pro features. No time limit.",
    },
    "genz": {
        "welcome_title": "ayyy welcome to orieon 🚀",
        "welcome_body": "drop a vid and watch the magic happen. everything's offline btw",
        "trial_title": "everything's unlocked, no cap",
        "trial_body_months": "you got {months} months free from today, till {date}. all pro features, zero catch 🔥",
        "trial_body_until": "everything's free till {date}. enjoy it while it lasts fr",
        "trial_body_forever": "it's all free now, forever. no cap, no strings, just vibes ✨",
        "extended_title": "your plan just got extended 🎉",
        "extended_body": "you got {remaining} more — free till {date}. stay locked in 🔒",
        "extended_body_forever": "it's free forever now. you're goated 🐐",
        "review_thanks_title": "thanks for the review 🐐",
        "review_thanks_body": "that {rating}-star review means a lot. you're the best fr",
        "plan_change_title": "free plan update 📢",
        "plan_change_body_months": "new signups get {months} months free now. we're being generous rn",
        "plan_change_body_until": "everything's free for everyone till {date}. no cap",
        "plan_change_body_forever": "it's all free now. forever. we're not even kidding 🔥",
    },
    "hype": {
        "welcome_title": "WELCOME TO THE SQUAD!! 🏆",
        "welcome_body": "DROP A VIDEO AND WATCH THE MAGIC HAPPEN!! everything runs on YOUR machine",
        "trial_title": "EVERYTHING IS UNLOCKED!! GO CRAZY",
        "trial_body_months": "BRO you got {months} MONTHS FREE till {date}!! ALL PRO FEATURES!! 💪",
        "trial_body_until": "EVERYTHING is FREE till {date}!! GO ABSOLUTELY CRAZY",
        "trial_body_forever": "IT'S FREE FOREVER!! NO LIMITS NO CAP NO STRINGS!! 🚀",
        "extended_title": "YOUR PLAN GOT EXTENDED!! 🎯",
        "extended_body": "you got {remaining} MORE — free till {date}!! KEEP GOING 💪",
        "extended_body_forever": "IT'S FREE FOREVER NOW!! YOU'RE UNSTOPPABLE 🏆",
        "review_thanks_title": "YOU'RE A LEGEND!! 👑",
        "review_thanks_body": "that {rating}-star review is INCREDIBLE!! you just made our DAY",
        "plan_change_title": "FREE PLAN JUST GOT EVEN BETTER!! 🔥",
        "plan_change_body_months": "NEW signups get {months} MONTHS FREE now!! INSANE",
        "plan_change_body_until": "EVERYTHING'S FREE for EVERYONE till {date}!! LET'S GOOO",
        "plan_change_body_forever": "IT'S ALL FREE NOW!! FOREVER!! GO CRAZY 🚀🚀🚀",
    },
    "witty": {
        "welcome_title": "Orieon's been expecting you.",
        "welcome_body": "Drop a video and let the magic happen. Everything stays on your machine — we're not that nosy.",
        "trial_title": "All Pro features are yours — for free",
        "trial_body_months": "Everything's on the house for {months} months, till {date}. You're welcome.",
        "trial_body_until": "Everything's free till {date}. After that, we'll have to talk numbers.",
        "trial_body_forever": "It's all free. Forever. We know, we're surprised too.",
        "extended_title": "Your plan just got better.",
        "extended_body": "You've got {remaining} more — free till {date}. Don't say we never gave you anything.",
        "extended_body_forever": "It's free forever now. We might regret this, but here we are.",
        "review_thanks_title": "You just made someone's day.",
        "review_thanks_body": "Your {rating}-star review? Chef's kiss. Literally put a smile on our faces.",
        "plan_change_title": "Free plan update — you'll like this",
        "plan_change_body_months": "New signups now get {months} months free. Generosity is our middle name.",
        "plan_change_body_until": "Everything's free for everyone till {date}. We're feeling generous.",
        "plan_change_body_forever": "It's all free now. Forever. Yes, really. No, there's no catch.",
    },
    "chill": {
        "welcome_title": "Hey. Welcome.",
        "welcome_body": "Drop a video to start. Everything runs offline.",
        "trial_title": "All features unlocked",
        "trial_body_months": "{months} months free from today, till {date}. All features, no catch.",
        "trial_body_until": "Free till {date}. All features.",
        "trial_body_forever": "Free forever. All features. No catch.",
        "extended_title": "Plan extended.",
        "extended_body": "{remaining} remaining — free till {date}.",
        "extended_body_forever": "Free forever now.",
        "review_thanks_title": "Thanks.",
        "review_thanks_body": "Your {rating}-star review helps. Appreciate it.",
        "plan_change_title": "Free plan updated.",
        "plan_change_body_months": "New signups get {months} months free.",
        "plan_change_body_until": "Free for everyone till {date}.",
        "plan_change_body_forever": "Free forever now.",
    },
}


def get_msg(personality: str, key: str, replacements: dict[str, str] | None = None) -> str:
    """Get a message for a personality. Falls back to 'friendly' if personality/key not found."""
    if personality not in MESSAGES:
        personality = "friendly"
    text = MESSAGES[personality].get(key, MESSAGES["friendly"].get(key, key))
    if replacements:
        for k, v in replacements.items():
            text = text.replace(f"{{{k}}}", v)
    return text
