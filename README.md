# ThreatTrace AI

ThreatTrace AI is an AI-powered Cyber Threat Intelligence system designed to analyze threat reports, extract cyber threat information, map attack behavior to MITRE ATT&CK, and support explainable threat investigation.

## Project Status

🚧 Currently under development as a Major Project.

## Planned Core Modules

- Cyber Threat Intelligence Collection
- NLP-based Threat Information Extraction
- MITRE ATT&CK Mapping
- Cyber Knowledge Graph
- Threat Actor Attribution
- Attack Path Reconstruction
- Threat Behaviour Prediction
- Risk Assessment
- Analyst RAG Copilot
- Investigation Dashboard

## Team

This project is being developed collaboratively by a team of four members.

## MITRE ATT&CK Enterprise STIX

ThreatTrace AI uses the MITRE ATT&CK Enterprise STIX dataset as a primary structured CTI source.

The dataset contains STIX objects representing threat groups, techniques, software and relationships between them.

The raw dataset is stored locally under:

data/raw/mitre/

Raw MITRE data is excluded from Git tracking because of its size.

The dataset is used as the foundation for later:
- Threat actor analysis
- Actor-technique relationships
- Actor-software relationships
- MITRE ATT&CK mapping
- Knowledge Graph construction