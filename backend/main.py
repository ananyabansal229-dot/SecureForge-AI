
import ast
import io
import json
import os
import re
import zipfile
from collections import Counter

import requests
from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

app = FastAPI(
    title="SecureForge AI",
    description="AI-ready software security analysis platform",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        os.getenv("FRONTEND_URL", "http://localhost:5173")
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_UPLOAD = 10 * 1024 * 1024
MAX_FILES = 500
MAX_TOTAL_SIZE = 30 * 1024 * 1024

SECRET_PATTERNS = [
    (
        "Potential API key",
        re.compile(r"""(?i)(api[_-]?key|secret[_-]?key)
        \s*[:=]\s*['"][^'"]{8,}['"]""", re.X)
    ),
    (
        "Potential password",
        re.compile(r"""(?i)(password|passwd)
        \s*[:=]\s*['"][^'"]{4,}['"]""", re.X)
    ),
    (
        "Potential access token",
        re.compile(r"""(?i)(access[_-]?token)
        \s*[:=]\s*['"][^'"]{8,}['"]""", re.X)
    ),
]


def finding(title, severity, file, line, description, recommendation):
    return {
        "title": title,
        "severity": severity,
        "file": file,
        "line": line,
        "description": description,
        "recommendation": recommendation,
        "source": "Static analysis"
    }


def scan_python(filename, content):
    findings = []

    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):

        if isinstance(node, ast.Call):

            name = ""

            if isinstance(node.func, ast.Name):
                name = node.func.id

            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr

            if name in ["eval", "exec"]:
                findings.append(finding(
                    "Dynamic code execution",
                    "High",
                    filename,
                    node.lineno,
                    "Dynamic execution can execute untrusted input.",
                    "Avoid eval() and exec(). Use safer parsing methods."
                ))

            if name in ["pickle_load", "loads"]:
                if isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        if node.func.value.id == "pickle":
                            findings.append(finding(
                                "Unsafe deserialization",
                                "High",
                                filename,
                                node.lineno,
                                "Loading untrusted pickle data can be dangerous.",
                                "Avoid deserializing untrusted pickle files."
                            ))

            if name in ["run", "Popen", "call"]:
                for keyword in node.keywords:
                    if keyword.arg == "shell":
                        if isinstance(keyword.value, ast.Constant):
                            if keyword.value.value is True:
                                findings.append(finding(
                                    "Shell execution enabled",
                                    "High",
                                    filename,
                                    node.lineno,
                                    "Shell execution with external input may "
                                    "create command injection risks.",
                                    "Avoid shell=True and pass arguments "
                                    "as a list."
                                ))

    return findings


def scan_secrets(filename, content):
    findings = []

    for line_number, line in enumerate(
        content.splitlines(), start=1
    ):
        for title, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(finding(
                    title,
                    "High",
                    filename,
                    line_number,
                    "A line matches a possible credential pattern. "
                    "This is not proof that a real secret is present.",
                    "Move secrets into environment variables and rotate "
                    "any exposed real credentials."
                ))

    return findings


def parse_requirements(content):
    packages = []

    for line in content.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        match = re.match(
            r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)",
            line
        )

        if match:
            packages.append({
                "name": match.group(1),
                "version": match.group(2),
                "ecosystem": "PyPI"
            })

    return packages


def parse_package_json(content):
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages = []

    dependencies = data.get("dependencies", {})

    for name, version in dependencies.items():
        version = re.sub(r"^[^0-9]*", "", str(version))

        if not version:
            continue

        packages.append({
            "name": name,
            "version": version,
            "ecosystem": "npm"
        })

    return packages


def check_osv(packages):
    findings = []

    if not packages:
        return findings

    queries = []

    for package in packages:
        queries.append({
            "package": {
                "name": package["name"],
                "ecosystem": package["ecosystem"]
            },
            "version": package["version"]
        })

    try:
        response = requests.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            timeout=15
        )

        response.raise_for_status()
        results = response.json().get("results", [])

    except requests.RequestException:
        return findings

    for package, result in zip(packages, results):
        for vulnerability in result.get("vulns", []):
            severity = "High"

            for severity_data in vulnerability.get("severity", []):
                if severity_data.get("type") == "CVSS_V3":
                    try:
                        score = float(
                            severity_data["score"].split("/")[0]
                        )
                    except (ValueError, IndexError):
                        score = 0

                    if score >= 9:
                        severity = "Critical"
                    elif score >= 7:
                        severity = "High"
                    elif score >= 4:
                        severity = "Medium"
                    else:
                        severity = "Low"

            severity = "High"

for severity_data in vulnerability.get("severity", []):
    if severity_data.get("type") == "CVSS_V3":
        try:
            score = float(
                severity_data["score"].split("/")[0]
            )
        except (ValueError, IndexError):
            score = 0

        if score >= 9:
            severity = "Critical"
        elif score >= 7:
            severity = "High"
        elif score >= 4:
            severity = "Medium"
        else:
            severity = "Low"

        break

            findings.append(finding(
                "Vulnerable dependency: " + package["name"],
                severity,
                "requirements.txt or package.json",
                0,
                vulnerability.get(
                    "summary",
                    "A matching vulnerability was found in OSV."
                ),
                "Review the OSV advisory and upgrade to a "
                "verified safe version."
            ))

    return findings


def calculate_score(findings):
    deductions = {
        "Critical": 25,
        "High": 15,
        "Medium": 7,
        "Low": 2
    }

    score = 100

    for item in findings:
        score -= deductions.get(item["severity"], 0)

    return max(0, score)


@app.get("/")
def home():
    return {
        "message": "Welcome to SecureForge AI API",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/api/health")
def health():
    return {"status": "healthy"}


@app.post("/api/scan")
async def scan_project(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a ZIP file."
        )

    raw_data = await file.read(MAX_UPLOAD + 1)

    if len(raw_data) > MAX_UPLOAD:
        raise HTTPException(
            status_code=413,
            detail="Upload exceeds the 10 MB limit."
        )

    try:
        archive = zipfile.ZipFile(io.BytesIO(raw_data))
    except zipfile.BadZipFile:
        raise HTTPException(
            status_code=400,
            detail="Invalid ZIP archive."
        )

    infos = [
        item for item in archive.infolist()
        if not item.is_dir()
    ]

    if len(infos) > MAX_FILES:
        raise HTTPException(
            status_code=400,
            detail="Too many files in the archive."
        )

    total_size = sum(item.file_size for item in infos)

    if total_size > MAX_TOTAL_SIZE:
        raise HTTPException(
            status_code=400,
            detail="Uncompressed archive is too large."
        )

    findings = []
    packages = []
    scanned_files = 0

    try:
        for item in infos:
            name = item.filename.replace("\\", "/")
            parts = name.split("/")

            if name.startswith("/") or ".." in parts:
                continue

            if item.flag_bits & 1:
                continue

            # Skip symbolic links.
            if (item.external_attr >> 16) & 0o170000 == 0o120000:
                continue

            if item.file_size > 2 * 1024 * 1024:
                continue

            if not name.lower().endswith((
                ".py", ".js", ".jsx", ".ts", ".tsx",
                ".json", ".txt", ".html", ".env"
            )):
                continue

            try:
                content = archive.read(item).decode("utf-8")
            except (UnicodeDecodeError, RuntimeError):
                continue

            scanned_files += 1

            if name.endswith(".py"):
                findings.extend(scan_python(name, content))

            findings.extend(scan_secrets(name, content))

            if name.endswith("requirements.txt"):
                packages.extend(parse_requirements(content))

            if name.endswith("package.json"):
                packages.extend(parse_package_json(content))

    finally:
        archive.close()

    findings.extend(check_osv(packages))

    counts = Counter(
        item["severity"] for item in findings
    )

    score = calculate_score(findings)

    if score >= 85:
        risk = "Low"
    elif score >= 65:
        risk = "Moderate"
    elif score >= 40:
        risk = "High"
    else:
        risk = "Critical"

    return {
        "project_name": file.filename,
        "security_score": score,
        "risk_level": risk,
        "scanned_files": scanned_files,
        "dependencies_checked": len(packages),
        "total_findings": len(findings),
        "severity_counts": {
            "Critical": counts.get("Critical", 0),
            "High": counts.get("High", 0),
            "Medium": counts.get("Medium", 0),
            "Low": counts.get("Low", 0)
        },
        "findings": findings,
        "disclaimer": (
            "Automated findings require human review. "
            "A high score does not guarantee software security."
        )
    }
