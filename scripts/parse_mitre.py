import json
import csv
from pathlib import Path


# MITRE ATT&CK Enterprise STIX dataset
DATASET_PATH = Path("data/raw/mitre/enterprise-attack.json")


def load_dataset():
    """Load the MITRE ATT&CK Enterprise STIX dataset."""

    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def extract_groups(objects):
    """Extract active MITRE threat groups."""

    groups = []

    for obj in objects:

        if obj.get("type") != "intrusion-set":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        groups.append({
            "id": obj.get("id"),
            "name": obj.get("name"),
            "aliases": obj.get("aliases", []),
            "description": obj.get("description", "")
        })

    return groups


def extract_techniques(objects):
    """Extract active MITRE ATT&CK techniques with ATT&CK IDs."""

    techniques = []

    for obj in objects:

        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        technique_id = None

        for reference in obj.get("external_references", []):
            if reference.get("source_name") == "mitre-attack":
                technique_id = reference.get("external_id")
                break

        if not technique_id:
            continue

        techniques.append({
            "stix_id": obj.get("id"),
            "technique_id": technique_id,
            "name": obj.get("name"),
            "description": obj.get("description", "")
        })

    return techniques
def extract_software(objects):
    """Extract active MITRE ATT&CK software."""

    software = []

    for obj in objects:

        if obj.get("type") not in ["malware", "tool"]:
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        software.append({
            "id": obj.get("id"),
            "name": obj.get("name"),
            "software_type": obj.get("type"),
            "description": obj.get("description", "")
        })

    return software

def save_groups(groups):
    """Save threat groups into a CSV file."""

    output_path = Path(
        "data/processed/mitre/threat_groups.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "id",
                "name",
                "aliases",
                "description"
            ]
        )

        writer.writeheader()

        for group in groups:

            writer.writerow({
                "id": group["id"],
                "name": group["name"],
                "aliases": "; ".join(
                    group["aliases"]
                ),
                "description": group["description"]
            })


def save_techniques(techniques):
    """Save techniques into a CSV file."""

    output_path = Path(
        "data/processed/mitre/techniques.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "stix_id",
                "technique_id",
                "name",
                "description"
            ]
        )

        writer.writeheader()

        for technique in techniques:

            writer.writerow({
                "stix_id": technique["stix_id"],
                "technique_id": technique["technique_id"],
                "name": technique["name"],
                "description": technique["description"]
            })
def save_software(software):
    """Save software into a CSV file."""

    output_path = Path(
        "data/processed/mitre/software.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        output_path,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "id",
                "name",
                "software_type",
                "description"
            ]
        )

        writer.writeheader()

        for item in software:

            writer.writerow({
                "id": item["id"],
                "name": item["name"],
                "software_type": item["software_type"],
                "description": item["description"]
            })

def main():

    print("Loading MITRE ATT&CK dataset...")

    data = load_dataset()

    objects = data.get("objects", [])

    print(
        f"Total STIX objects: {len(objects)}"
    )

    print("Extracting threat groups...")

    groups = extract_groups(objects)

    print("Extracting techniques...")

    techniques = extract_techniques(objects)

    print("Extracting software...")

    software = extract_software(objects)

    print(
        f"Software extracted: {len(software)}"
    )

    print(
        f"Threat groups extracted: {len(groups)}"
    )

    print(
        f"Techniques extracted: {len(techniques)}"
    )

    save_groups(groups)

    save_techniques(techniques)

    save_software(software)

    print("\nOutput files created:")

    print(
        "data/processed/mitre/threat_groups.csv"
    )

    print(
        "data/processed/mitre/techniques.csv"
    )

    print(
    "data/processed/mitre/software.csv"
    )

if __name__ == "__main__":
    main()