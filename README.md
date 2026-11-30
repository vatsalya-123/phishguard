# PhishGuard

### Real-Time Phishing Detection with Human-in-the-Loop Override

PhishGuard is a full-stack phishing investigation platform that combines machine learning-based email and URL analysis with authenticated human review.

It helps users investigate suspicious emails and URLs, understand model-generated risk assessments, and record human decisions through an auditable review workflow.

## Key Features

- **Email Analysis:** Investigates email content using a machine learning fusion model.
- **URL Scanning:** Analyses URL and domain characteristics to identify suspicious links.
- **Risk Classification:** Assigns Deliver, Review, or Quarantine recommendations.
- **User Authentication:** Supports registration, login, and role-based access.
- **Human-in-the-Loop Review:** Allows authorised users to override model recommendations with a reason.
- **Audit Trail:** Preserves original model decisions and subsequent human review events.
- **Investigation History:** Allows users to access their own investigation records.
- **Admin Monitoring:** Supports administrative audit monitoring.

## System Architecture

The application connects the frontend, backend, machine learning pipeline, and database.

```text
+----------------------+
|    React Frontend    |
|     Vite + React     |
+----------+-----------+
           |
           | REST API
           |
+----------v-----------+
|    FastAPI Backend   |
| Authentication & API |
+----------+-----------+
           |
     +-----+------------------+
     |            |           |
+----v-----+ +----v-----+ +---v--------+
|  Email   | |   URL    | |  Database  |
| Analysis | | Scanner  | |  & Audit   |
+----+-----+ +----------+ +------------+
     |
+----v-----------------+
|   Risk Assessment    |
| Deliver / Review /   |
| Quarantine           |
+----------+-----------+
           |
+----------v-----------+
| Human Review & Audit |
+----------------------+
```

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React 18, Vite, JavaScript |
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn, XGBoost, TF-IDF |
| Database | SQLAlchemy, SQLite / PostgreSQL |
| Migrations | Alembic |
| Authentication | JWT, Argon2 |
| API Protection | CORS, rate limiting |
| Testing | Pytest |
| Development | Git, GitHub, VS Code |

## Project Structure

```text
PhishGuard/
|
+-- backend/
|   +-- app/
|   |   +-- api/
|   |   +-- core/
|   |   +-- db/
|   |   +-- models/
|   |   +-- schemas/
|   |   +-- services/
|   +-- migrations/
|   +-- tests/
|
+-- frontend/
|   +-- src/
|   +-- public/
|   +-- package.json
|
+-- src/
|   +-- fusion_email.py
|   +-- url_scanner.py
|   +-- benchmark_fusion.py
|   +-- host_benchmark.py
|
+-- models/
+-- data/
+-- reports/
+-- results/
+-- tests/
+-- notebooks/
+-- requirements.txt
+-- alembic.ini
+-- README.md
```

## Installation and Setup

### Prerequisites

- Python 3.12 or compatible version
- Node.js and npm
- Git

### 1. Clone the Repository

```powershell
git clone https://github.com/vatsalya-123/phishguard.git
cd phishguard
```

### 2. Create and Activate a Virtual Environment

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install Backend Dependencies

```powershell
pip install -r backend/requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root using `.env.example` as a reference.

For local development, configure:

```env
APP_ENV=development
JWT_SECRET_KEY=replace-with-a-strong-secret-at-least-32-characters
PHISHGUARD_ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
RATE_LIMIT_STORAGE_URI=memory://
```

The application uses SQLite by default when `DATABASE_URL` is not specified.

For production deployments, configure PostgreSQL and Redis as appropriate.

### 5. Run Database Migrations

```powershell
alembic upgrade head
```

### 6. Start the Backend

```powershell
uvicorn backend.app.main:app --reload
```

Backend: http://127.0.0.1:8000

API documentation: http://127.0.0.1:8000/docs

Health endpoint: http://127.0.0.1:8000/api/health

### 7. Start the Frontend

Open a separate terminal:

```powershell
cd frontend
npm install
```

Create `frontend/.env` using `frontend/.env.example`.

Start the frontend:

```powershell
npm run dev
```

Frontend: http://localhost:5173

## Machine Learning Models and Artifacts

PhishGuard uses separate machine learning components for email and URL analysis.

| Artifact | Purpose |
|---|---|
| `email_fusion_model.joblib` | Email text and URL-feature fusion model |
| `domain_model.joblib` | Domain-based classification model |
| `thresholds.json` | Decision thresholds used during inference |

The trained `.joblib` model files are excluded from Git tracking. They must be obtained separately or generated through the corresponding training pipeline before running model inference.

Place the required artifacts inside the `models/` directory.

The application uses configurable thresholds to classify model outputs into three recommendation zones:

- **Deliver:** Low-risk assessment.
- **Review:** Requires additional human attention.
- **Quarantine:** High-risk assessment.

These recommendations do not guarantee that a message or URL is safe or malicious.

## API Overview

The FastAPI backend provides endpoints for authentication, investigations, and system health.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | API root |
| `/api/health` | GET | Health check |
| `/api/auth/register` | POST | User registration |
| `/api/auth/login` | POST | User authentication |
| `/api/auth/me` | GET | Current authenticated user |
| `/api/email/investigations` | POST | Submit email investigation |
| `/api/investigations` | GET | Retrieve user's investigations |

Additional investigation and administrative endpoints support human overrides and audit monitoring.

Interactive API documentation is available at `/docs` when the backend is running.

## Human-in-the-Loop Decision Workflow

A key feature of PhishGuard is preserving human judgement alongside machine learning predictions.

1. The system analyses the submitted email or URL.
2. The machine learning pipeline produces a risk assessment.
3. The system generates a Deliver, Review, or Quarantine recommendation.
4. An authorised user reviews the investigation.
5. The user can submit an override with a reason.
6. The original model decision remains unchanged.
7. The human decision is recorded as a separate audit event.

This append-only approach preserves decision history and improves accountability.

## Machine Learning Methodology

The email detection pipeline combines textual and URL-derived information.

The research approach includes:

- TF-IDF-based email text representation.
- Logistic Regression for text classification.
- URL feature extraction.
- Source-aware out-of-fold predictions.
- Logistic Regression-based fusion model.
- Training-side threshold selection.
- Independent holdout evaluation.

The URL analysis component examines structural and domain-related characteristics to support suspicious URL detection.

Model evaluation considers generalisation across different data sources rather than relying only on a single random split.

## Testing and Verification

The project includes automated backend and machine learning tests.

The following checks were completed during development:

| Verification | Result |
|---|---|
| Backend test suite | 23 tests passed |
| FastAPI application import | Successful |
| Frontend production build | Successful |
| User authentication | Manually verified |
| Email investigation | Manually verified |
| Human decision override | Manually verified |
| Administrative audit log | Manually verified |
| Mobile navigation and keyboard focus | Manually verified |

Run backend tests:

```powershell
python -m pytest backend/tests -q
```

Build the frontend:

```powershell
cd frontend
npm run build
```

## Security Considerations

PhishGuard incorporates:

- JWT-based authentication.
- Argon2 password hashing.
- Role-based access control.
- Ownership checks for investigation records.
- Rate limiting on authentication endpoints.
- Configurable CORS policies.
- Environment-based secret management.
- Append-only human decision audit records.

Production deployments should use strong secrets, HTTPS, secure database credentials, and appropriately configured Redis-backed rate limiting.

The project has not undergone a formal external security audit or penetration test.

## Current Limitations

- Detection quality depends on training data and model artifacts.
- Model scores are not calibrated probabilities of real-world phishing.
- URL scanning analyses URL characteristics without visiting the destination.
- Redirect traversal and live threat-intelligence lookups are not implemented.
- Email attachment and header analysis are outside the current scope.
- Quarantine is a recommendation and does not automatically block or isolate messages.
- Dataset provenance and label quality may affect generalisation.

## Future Improvements

Potential extensions include:

- Integration with live threat-intelligence sources.
- Email header and attachment analysis.
- More extensive external validation.
- Model calibration and explainability.
- Integration with email security workflows.
- Expanded investigation analytics and reporting.

## Project Status

PhishGuard is a developed full-stack machine learning investigation platform with a working frontend, backend API, model inference components, authentication, and human-in-the-loop review workflow.

The project demonstrates the integration of machine learning, web development, database management, application security, and human decision support.

## Project Links

- **GitHub Repository:** https://github.com/vatsalya-123/phishguard
- **API Documentation:** http://127.0.0.1:8000/docs (available when running locally)
- **Frontend:** http://localhost:5173 (available when running locally)
