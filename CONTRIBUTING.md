# Contributing to ThreatTrace AI

ThreatTrace AI is developed collaboratively by four team members.

## Branch Rules

Do not develop directly on the `main` branch.

Development flow:

main
  ↑
develop
  ↑
feature branches

## Before Starting Work

Always update your local `develop` branch:

git checkout develop
git pull origin develop

Then create a feature branch:

git checkout -b feature/your-feature-name

Examples:

feature/mitre-data-setup
feature/report-parser
feature/actor-analysis
feature/source-registry

## Commits

Keep commits small and meaningful.

Examples:

feat(data): add MITRE STIX parser
feat(nlp): add threat report text extraction
data(cisa): add KEV ingestion script
fix(graph): handle duplicate technique nodes
test(data): add MITRE parser tests
docs: update project architecture

Avoid messages such as:

update
changes
final
done
work
test123

## Pull Requests

1. Push your feature branch.
2. Open a Pull Request into `develop`.
3. Another team member should review the changes.
4. Resolve any requested changes.
5. Merge only after review.
6. Delete the feature branch after merging.

## Important Rules

- Never commit API keys or passwords.
- Never commit the `.env` file.
- Do not commit large datasets or threat-report PDFs.
- Do not commit trained model weights unless specifically required.
- Pull the latest `develop` changes regularly.
- Do not create fake commits only to increase contribution count.