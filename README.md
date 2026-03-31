# SignalSafe AI

SignalSafe AI is a full-stack hackathon project for the AI/ML track. It analyzes suspicious messages, emails, and form prompts to detect scam patterns, privacy overreach, coercion, impersonation, and financial extraction signals, then explains the result and generates a safer response path.

## Why this is a strong hackathon project

- Unique angle: it combines AI-style risk detection with defensive coaching, not just classification.
- High demo value: judges can paste content, watch live scores update, and instantly see safer rewrite suggestions.
- Practical impact: the product is easy to understand, relevant, and visibly useful for students, job seekers, families, and teams.
- Explainable pipeline: the backend returns tactic matches, timeline stages, recommendations, and model-card details.

## Stack

- Frontend: HTML, CSS, vanilla JavaScript
- Backend: Python standard library HTTP server
- AI pipeline: local explainable safety scoring engine in `src/pipeline.py`

## Run locally

```bash
python server.py
```

Then open `http://127.0.0.1:8000`.
