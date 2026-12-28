"""Read a shell command only if it is one plain command.

Works out the words that sh, bash or zsh would run, and refuses anything that
could start a second command, change the first one or depend on the machine:
pipes, substitutions, redirects, variables, wildcards and so on. Text inside
single quotes is literal, so it may hold anything.
"""

from __future__ import annotations

_NEVER_BARE = set(";&|<>$`\\(){}*?[]!")
_NEVER_IN_DOUBLE = set("$`\\!")
_NEVER_FIRST = set("~#=")


def split_plain(command: str) -> list[str] | None:
    """Return the words of one plain command, or None if it is anything more."""
    words: list[str] = []
    word: str | None = None  # None between words, so '' still counts as a word
    quote = ""
    for char in command:
        if (ord(char) < 32 and char != "\t") or ord(char) == 127:
            return None
        if quote:
            if char == quote:
                quote = ""
            elif quote == '"' and char in _NEVER_IN_DOUBLE:
                return None
            else:
                word = (word or "") + char
        elif char in " \t":
            if word is not None:
                words.append(word)
            word = None
        elif char in "'\"":
            quote, word = char, word or ""
        elif (
            char in _NEVER_BARE
            or (char in _NEVER_FIRST and not word)
            or char == "~"
            and word
            and word[-1] in "=:"
        ):
            return None
        else:
            word = (word or "") + char
    if quote:
        return None
    return words if word is None else [*words, word]


def matches(command: str, allowed: list[str]) -> bool | None:
    """Is this command on the list? None means it is not one plain command.

    "git status" allows exactly that. "git diff *" allows any words after it.
    """
    words = split_plain(command)
    if not words:
        return None
    for entry in allowed:
        rule = entry.split()
        if rule[-1] == "*":
            if words[: len(rule) - 1] == rule[:-1]:
                return True
        elif words == rule:
            return True
    return False
