
# SecureForge AI

### AI-Powered Secure Software Development & Supply Chain Intelligence Platform

**Build Smart. Scan Deep. Ship Secure.**

## Overview

SecureForge AI is a web-based software security analysis platform designed to help developers identify potential security vulnerabilities before deploying their applications.

It combines static source-code analysis, exposed-secret detection, software dependency vulnerability checking and intelligent security recommendations in one unified interface.

## Problem Statement

Modern software applications depend on source code, third-party libraries and open-source packages.

These dependencies can introduce security vulnerabilities, exposed credentials and insecure coding practices.

Developers often use separate tools to identify these problems, making security analysis fragmented and difficult to understand.

SecureForge AI aims to simplify this process through a unified software security intelligence platform.

## Proposed Solution

SecureForge AI provides a centralized platform where developers can upload their projects and receive security analysis reports.

The platform aims to:

- Detect insecure coding patterns.
- Identify potentially exposed credentials.
- Analyze third-party dependencies.
- Check known vulnerabilities using the OSV database.
- Generate project security scores.
- Provide actionable security recommendations.
- Improve software supply chain transparency.

## Key Features

### 1. Source Code Analysis
Identify selected insecure coding patterns using static analysis.

### 2. Secret Detection
Identify potential hardcoded API keys, passwords and access tokens.

### 3. Dependency Vulnerability Analysis
Check versioned Python and npm dependencies against OSV vulnerability information.

### 4. Security Scoring
Generate an indicative security score based on detected findings.

### 5. Vulnerability Reports
Display findings with severity, affected file and recommended actions.

### 6. AI-Ready Architecture
Designed for future integration of AI-powered explanations and remediation assistance.

## Technology Stack

Frontend:
- React.js
- JavaScript
- CSS
- Vite

Backend:
- Python
- FastAPI
- REST API

Security Analysis:
- Python AST-based checks
- Regular-expression-based secret detection
- OSV Vulnerability API

Future Integrations:
- Semgrep
- Bandit
- Gitleaks
- CycloneDX
- PostgreSQL
- LLM-powered security assistant

## System Architecture

Developer
    |
React Frontend
    |
FastAPI Backend
    |
Project Validation
    |
Security Analysis Engine
    |
Code Analysis + Secret Detection
    |
Dependency Vulnerability Checking
    |
Risk Scoring
    |
Security Dashboard

## Project Structure

SecureForge-AI/
|
|-- backend/
|   |-- main.py
|   |-- requirements.txt
|   |-- .env.example
|   |-- database/
|   |-- scanners/
|   |-- services/
|
|-- frontend/
|   |-- src/
|   |   |-- App.jsx
|   |   |-- main.jsx
|   |   |-- index.css
|   |-- index.html
|   |-- package.json
|   |-- vite.config.js
|
|-- docs/
|
|-- README.md
|-- LICENSE
|-- .gitignore

## Installation and Setup

### Requirements

- Python 3.10 or higher
- Node.js 20 or higher
- npm
- Git (optional)

### Backend Setup

Open a terminal inside the backend folder.

Create a virtual environment:

python -m venv venv

Activate it on Windows:

venv\Scripts\activate

Install dependencies:

pip install -r requirements.txt

Start the backend:

uvicorn main:app --reload

Backend address:

http://localhost:8000

API documentation:

http://localhost:8000/docs

### Frontend Setup

Open another terminal inside the frontend folder.

Install dependencies:

npm install

Start the frontend:

npm run dev

Frontend address:

http://localhost:5173

## How to Use

1. Open the SecureForge AI web application.
2. Select a source-code project in ZIP format.
3. Start the security scan.
4. Wait for the backend to analyze the project.
5. Review the security score.
6. Examine detected findings.
7. Read recommended actions.

## Current MVP Limitations

- Supports ZIP project uploads.
- Initial code checks focus on selected Python patterns.
- Secret detection uses basic pattern matching and can produce false positives.
- Dependency checks require exact versions in supported manifest formats.
- OSV checks require an internet connection.
- AI-generated explanations and automated code fixes are not yet implemented.
- Scan history and persistent database storage are planned.
- A high security score does not guarantee that an application is secure.

## Future Enhancements

- AI-powered security assistant.
- Advanced code analysis using Semgrep and Bandit.
- GitHub repository integration.
- Software Bill of Materials generation.
- Advanced dependency risk monitoring.
- Security policy enforcement.
- Persistent scan history.
- PDF security reports.
- CI/CD integration.
- Team collaboration.

## Innovation

SecureForge AI aims to bring code security analysis, dependency risk assessment and developer-friendly remediation guidance together in one platform.

Its objective is to make software security more accessible, understandable and actionable.

## Disclaimer

This project is an educational hackathon MVP.

Automated scanning results are indicative and should be reviewed by qualified developers or security professionals before making production security decisions.
