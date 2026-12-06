#!/usr/bin/env python3
import argparse
from pathlib import Path


def raw_string_end(text, start):
    cursor = start + 1
    while cursor < len(text) and text[cursor] == "#":
        cursor += 1
    if cursor >= len(text) or text[cursor] != '"':
        return None
    hashes = text[start + 1 : cursor]
    delimiter = '"' + hashes
    end = text.find(delimiter, cursor + 1)
    if end == -1:
        return len(text)
    return end + len(delimiter)


def quoted_end(text, start, quote):
    cursor = start + 1
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
        elif text[cursor] == quote:
            return cursor + 1
        else:
            cursor += 1
    return len(text)


def comment_spans(text):
    spans = []
    cursor = 0
    while cursor < len(text):
        if text.startswith("#[doc =", cursor) or text.startswith("#[doc(", cursor):
            end = text.find("\n", cursor + 2)
            end = len(text) if end == -1 else end
            spans.append((cursor, end))
            cursor = end
            continue
        if text.startswith("//", cursor):
            end = text.find("\n", cursor + 2)
            end = len(text) if end == -1 else end
            spans.append((cursor, end))
            cursor = end
            continue
        if text.startswith("/*", cursor):
            depth = 1
            end = cursor + 2
            while end < len(text) and depth:
                if text.startswith("/*", end):
                    depth += 1
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            spans.append((cursor, end))
            cursor = end
            continue
        if text[cursor] == "r":
            end = raw_string_end(text, cursor)
            if end is not None:
                cursor = end
                continue
        if text[cursor] == '"':
            cursor = quoted_end(text, cursor, '"')
            continue
        if (
            text[cursor] == "'"
            and cursor + 2 < len(text)
            and (text[cursor + 1] == "\\" or text[cursor + 2] == "'")
        ):
            cursor = quoted_end(text, cursor, "'")
            continue
        cursor += 1
    return spans


def remove_comments(text):
    for start, end in reversed(comment_spans(text)):
        line_start = text.rfind("\n", 0, start) + 1
        if text[line_start:start].strip() == "":
            start = line_start
        elif text[line_start:start].endswith(" "):
            start = len(text[line_start:start].rstrip()) + line_start
        text = text[:start] + text[end:]
    return text


def rust_files(paths):
    files = []
    for path in paths:
        if path.is_dir():
            files.extend(path.rglob("*.rs"))
        elif path.suffix == ".rs":
            files.append(path)
    return sorted(set(files))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "paths", nargs="*", default=[Path("src"), Path("tests")], type=Path
    )
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args()
    failed = False
    for path in rust_files(args.paths):
        text = path.read_text()
        spans = comment_spans(text)
        if not spans:
            continue
        if args.fix:
            path.write_text(remove_comments(text))
        else:
            failed = True
            for start, _ in spans:
                line = text.count("\n", 0, start) + 1
                print(f"{path}:{line}: comments are forbidden in Rust source and tests")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
