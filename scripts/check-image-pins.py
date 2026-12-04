"""Check image references in the repository's Dockerfile, Compose and CI."""

from pathlib import Path
import re
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}")
FROM = re.compile(r"FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
YAML_IMAGE = re.compile(r"""(?:image|'image'|"image")\s*:\s*(.*)""")
DOCKER_COMMAND = re.compile(r"(?:-?\s*run:\s*)?docker\s+(?:container\s+)?(?:run|pull)\s+")
OPTIONS_WITH_VALUE = {
    "--cap-add", "--entrypoint", "--env", "--env-file", "--label", "--mount",
    "--name", "--network", "--platform", "--publish", "--pull", "--user",
    "--volume", "--workdir", "-e", "-l", "-p", "-u", "-v", "-w",
}


def command_image(command):
    args = iter(shlex.split(command, comments=True))
    for arg in args:
        if arg == "--":
            return next(args, "")
        if not arg.startswith("-"):
            return arg
        if arg in OPTIONS_WITH_VALUE:
            next(args, None)
    return ""


def image_references(path):
    stages = {"scratch"}
    lines = enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
    for number, line in lines:
        while line.endswith("\\"):
            line = line[:-1] + next(lines, (None, ""))[1].lstrip()
        line = line.strip()
        if path.name == "Dockerfile":
            if match := FROM.match(line):
                image, alias = match.groups()
                if image.lower() not in stages:
                    yield number, image
                if alias:
                    stages.add(alias.lower())
        elif match := YAML_IMAGE.fullmatch(line):
            value = shlex.split(match[1], comments=True)
            yield number, value[0] if len(value) == 1 else ""
        elif path.parent.name == "workflows" and (match := DOCKER_COMMAND.match(line)):
            try:
                yield number, command_image(line[match.end():])
            except ValueError as error:
                yield number, str(error)


def main():
    paths = [
        ROOT / "Dockerfile", ROOT / "compose.yaml",
        *sorted((ROOT / ".github/workflows").glob("*.y*ml")),
    ]
    invalid = []
    for path in paths:
        for number, image in image_references(path):
            if not PIN.fullmatch(image):
                invalid.append(f"{path.relative_to(ROOT)}:{number}: "
                               f"expected an image pinned by SHA-256, got {image!r}")
    if invalid:
        print("\n".join(invalid), file=sys.stderr)
        return 1
    print("Container image pins are valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
