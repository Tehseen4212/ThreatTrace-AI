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


def extract_relationships(objects, groups, techniques, software):
    """
    Extract active actor-technique and actor-software relationships.
    Enforces mutually exclusive validation accounting across all relationship objects.
    """
    group_map = {g["id"]: g for g in groups}
    technique_map = {t["stix_id"]: t for t in techniques}
    software_map = {s["id"]: s for s in software}

    all_objects = {obj["id"]: obj for obj in objects if "id" in obj}

    actor_technique_rels = []
    actor_software_rels = []

    seen_actor_technique_keys = set()
    seen_actor_software_keys = set()

    validation_counters = {
        "total_relationship_objects": 0,
        "actor_technique_relationships_extracted": 0,
        "actor_software_relationships_extracted": 0,
        "unresolved_source_references": 0,
        "unresolved_target_references": 0,
        "revoked_deprecated_references_skipped": 0,
        "duplicate_relationships_skipped": 0,
        "unsupported_relationship_types_skipped": 0
    }

    for obj in objects:
        if obj.get("type") != "relationship":
            continue

        validation_counters["total_relationship_objects"] += 1

        # 1. Relationship object itself is revoked or deprecated
        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            validation_counters["revoked_deprecated_references_skipped"] += 1
            continue

        src_id = obj.get("source_ref")
        tgt_id = obj.get("target_ref")
        rel_type = obj.get("relationship_type")
        rel_stix_id = obj.get("id")

        src_obj = all_objects.get(src_id)
        tgt_obj = all_objects.get(tgt_id)

        # 2. Unresolved source reference
        if not src_obj:
            validation_counters["unresolved_source_references"] += 1
            continue

        # 3. Unresolved target reference
        if not tgt_obj:
            validation_counters["unresolved_target_references"] += 1
            continue

        # 4. Revoked or deprecated source or target entity
        if (src_obj.get("revoked", False) or src_obj.get("x_mitre_deprecated", False) or
                tgt_obj.get("revoked", False) or tgt_obj.get("x_mitre_deprecated", False)):
            validation_counters["revoked_deprecated_references_skipped"] += 1
            continue

        # 5. Active entity type matching
        is_actor_src = src_id in group_map
        is_tech_tgt = tgt_id in technique_map
        is_soft_tgt = tgt_id in software_map

        if is_actor_src and is_tech_tgt:
            unique_key = (src_id, tgt_id, rel_type)
            if unique_key in seen_actor_technique_keys:
                validation_counters["duplicate_relationships_skipped"] += 1
            else:
                seen_actor_technique_keys.add(unique_key)
                validation_counters["actor_technique_relationships_extracted"] += 1
                actor_technique_rels.append({
                    "relationship_id": rel_stix_id,
                    "actor_stix_id": src_id,
                    "actor_name": group_map[src_id]["name"],
                    "technique_stix_id": tgt_id,
                    "technique_id": technique_map[tgt_id]["technique_id"],
                    "technique_name": technique_map[tgt_id]["name"],
                    "relationship_type": rel_type
                })

        elif is_actor_src and is_soft_tgt:
            unique_key = (src_id, tgt_id, rel_type)
            if unique_key in seen_actor_software_keys:
                validation_counters["duplicate_relationships_skipped"] += 1
            else:
                seen_actor_software_keys.add(unique_key)
                validation_counters["actor_software_relationships_extracted"] += 1
                actor_software_rels.append({
                    "relationship_id": rel_stix_id,
                    "actor_stix_id": src_id,
                    "actor_name": group_map[src_id]["name"],
                    "software_stix_id": tgt_id,
                    "software_name": software_map[tgt_id]["name"],
                    "software_type": software_map[tgt_id]["software_type"],
                    "relationship_type": rel_type
                })

        else:
            validation_counters["unsupported_relationship_types_skipped"] += 1

    return actor_technique_rels, actor_software_rels, validation_counters


def save_actor_technique_relationships(actor_technique_rels):
    """Save actor-technique relationships into a CSV file."""
    output_path = Path("data/processed/mitre/actor_technique_relationships.csv")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "relationship_id",
                "actor_stix_id",
                "actor_name",
                "technique_stix_id",
                "technique_id",
                "technique_name",
                "relationship_type"
            ]
        )
        writer.writeheader()
        for rel in actor_technique_rels:
            writer.writerow(rel)


def save_actor_software_relationships(actor_software_rels):
    """Save actor-software relationships into a CSV file."""
    output_path = Path("data/processed/mitre/actor_software_relationships.csv")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "relationship_id",
                "actor_stix_id",
                "actor_name",
                "software_stix_id",
                "software_name",
                "software_type",
                "relationship_type"
            ]
        )
        writer.writeheader()
        for rel in actor_software_rels:
            writer.writerow(rel)


def save_relationship_validation(validation_data):
    """Save relationship validation counters to a JSON file."""
    output_path = Path("data/processed/mitre/relationship_validation.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(validation_data, file, indent=4)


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

    print("Extracting relationships...")

    actor_tech_rels, actor_soft_rels, validation_data = extract_relationships(
        objects, groups, techniques, software
    )

    print(
        f"Total relationship STIX objects: {validation_data['total_relationship_objects']}"
    )

    print(
        f"Actor-technique relationships extracted: {validation_data['actor_technique_relationships_extracted']}"
    )

    print(
        f"Actor-software relationships extracted: {validation_data['actor_software_relationships_extracted']}"
    )

    save_groups(groups)

    save_techniques(techniques)

    save_software(software)

    save_actor_technique_relationships(actor_tech_rels)

    save_actor_software_relationships(actor_soft_rels)

    save_relationship_validation(validation_data)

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

    print(
        "data/processed/mitre/actor_technique_relationships.csv"
    )

    print(
        "data/processed/mitre/actor_software_relationships.csv"
    )

    print(
        "data/processed/mitre/relationship_validation.json"
    )


if __name__ == "__main__":
    main()