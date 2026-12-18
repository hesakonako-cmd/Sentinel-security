
import re


class DependencyParser:
    """Parse pinned Python dependencies from requirements files."""

    PACKAGE_PATTERN = re.compile(
        r"^([A-Za-z0-9][A-Za-z0-9._-]*)"
        r"(?:\[.*\])?==([A-Za-z0-9.+!_-]+)$"
    )

    def parse_file(self, file_path):
        """Read and parse a requirements.txt file."""

        with open(file_path, "r", encoding="utf-8") as file:
            return self.parse_content(file.read())

    def parse_content(self, content):
        """Extract package names and versions from requirements text."""

        dependencies = []
        errors = []

        for line_number, raw_line in enumerate(
            content.splitlines(), start=1
        ):
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            if line.startswith(("-", "--")):
                errors.append({
                    "line": line_number,
                    "entry": line,
                    "reason": "Options and included files are not supported yet."
                })
                continue

            line = line.split(";", 1)[0].strip()

            match = self.PACKAGE_PATTERN.fullmatch(line)

            if not match:
                errors.append({
                    "line": line_number,
                    "entry": line,
                    "reason": "Expected an exact package version, such as requests==2.32.0."
                })
                continue

            package_name, version = match.groups()

            dependencies.append({
                "name": package_name,
                "version": version
            })

        return {
            "dependencies": dependencies,
            "errors": errors,
            "total": len(dependencies)
        }
