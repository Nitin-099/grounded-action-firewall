# Grounded Action Firewall

Team NavYug

## Overview

Grounded Action Firewall is a security layer designed to verify AI agent actions against trusted, verifiable sources before execution.

## Core Decisions

- ALLOW: Action passes all required checks.
- BLOCK: Action is unsafe or unsupported.
- REVIEW: Human approval is required.

## Technology Stack

- Python
- FastAPI
- Pydantic
- Pytest