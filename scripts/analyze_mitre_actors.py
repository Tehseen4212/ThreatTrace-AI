import csv
import json
import statistics
from pathlib import Path

PROCESSED_DIR = Path("data/processed/mitre")
GROUPS_CSV = PROCESSED_DIR / "threat_groups.csv"
ACTOR_TECH_CSV = PROCESSED_DIR / "actor_technique_relationships.csv"
ACTOR_SOFT_CSV = PROCESSED_DIR / "actor_software_relationships.csv"

OUTPUT_STATS_CSV = PROCESSED_DIR / "actor_statistics.csv"
OUTPUT_SUMMARY_JSON = PROCESSED_DIR / "actor_comparison_summary.json"
OUTPUT_RECOMMENDED_CSV = PROCESSED_DIR / "recommended_candidate_actors.csv"


def load_actor_data():
    """Load active threat groups and associate technique and software relationships."""

    if not GROUPS_CSV.exists():
        raise FileNotFoundError(f"Missing required file: {GROUPS_CSV}")
    if not ACTOR_TECH_CSV.exists():
        raise FileNotFoundError(f"Missing required file: {ACTOR_TECH_CSV}")
    if not ACTOR_SOFT_CSV.exists():
        raise FileNotFoundError(f"Missing required file: {ACTOR_SOFT_CSV}")

    actors = {}

    with open(GROUPS_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            actor_id = row["id"]
            actors[actor_id] = {
                "actor_stix_id": actor_id,
                "actor_name": row["name"],
                "techniques": set(),
                "software": set(),
                "malware": set(),
                "tools": set()
            }

    actor_tech_rows_count = 0
    with open(ACTOR_TECH_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            actor_tech_rows_count += 1
            actor_id = row["actor_stix_id"]
            tech_id = row["technique_stix_id"]
            if actor_id in actors:
                actors[actor_id]["techniques"].add(tech_id)

    actor_soft_rows_count = 0
    with open(ACTOR_SOFT_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            actor_soft_rows_count += 1
            actor_id = row["actor_stix_id"]
            soft_id = row["software_stix_id"]
            stype = row.get("software_type", "")
            if actor_id in actors:
                actors[actor_id]["software"].add(soft_id)
                if stype == "malware":
                    actors[actor_id]["malware"].add(soft_id)
                elif stype == "tool":
                    actors[actor_id]["tools"].add(soft_id)

    actor_list = []
    for a in actors.values():
        tech_count = len(a["techniques"])
        soft_count = len(a["software"])
        malware_count = len(a["malware"])
        tool_count = len(a["tools"])
        total_rel_count = tech_count + soft_count

        actor_list.append({
            "actor_stix_id": a["actor_stix_id"],
            "actor_name": a["actor_name"],
            "unique_technique_count": tech_count,
            "unique_software_count": soft_count,
            "malware_count": malware_count,
            "tool_count": tool_count,
            "total_relationship_count": total_rel_count,
            "composite_score": total_rel_count
        })

    return actor_list, actor_tech_rows_count, actor_soft_rows_count


def calculate_distribution_stats(values):
    """Calculate min, max, mean, median, q1, q3, and iqr for a numeric series."""
    if not values:
        return {
            "min": 0, "max": 0, "mean": 0.0, "median": 0.0,
            "q1": 0.0, "q3": 0.0, "iqr": 0.0
        }

    s_vals = sorted(values)
    mn = min(s_vals)
    mx = max(s_vals)
    mean_val = round(statistics.mean(s_vals), 2)
    median_val = round(statistics.median(s_vals), 2)

    if len(s_vals) >= 4:
        q_list = statistics.quantiles(s_vals, n=4)
        q1 = round(q_list[0], 2)
        q3 = round(q_list[2], 2)
    else:
        q1 = median_val
        q3 = median_val

    iqr = round(q3 - q1, 2)

    return {
        "min": mn,
        "max": mx,
        "mean": mean_val,
        "median": median_val,
        "q1": q1,
        "q3": q3,
        "iqr": iqr
    }


def classify_sufficiency_tiers(actor_list, mean_tech, median_tech, mean_soft, median_soft):
    """
    Classify actors into mutually exclusive data sufficiency tiers.
    Evaluation priority:
      1. Insufficient Data: tech_count == 0 OR soft_count == 0
      2. High Data: tech_count >= mean_tech AND soft_count >= mean_soft
      3. Sufficient Data: tech_count >= median_tech AND soft_count >= median_soft
      4. Low Data: all remaining non-zero actors
    """
    tier_counts = {
        "Insufficient Data": 0,
        "High Data": 0,
        "Sufficient Data": 0,
        "Low Data": 0
    }

    for actor in actor_list:
        tc = actor["unique_technique_count"]
        sc = actor["unique_software_count"]

        if tc == 0 or sc == 0:
            tier = "Insufficient Data"
        elif tc >= mean_tech and sc >= mean_soft:
            tier = "High Data"
        elif tc >= median_tech and sc >= median_soft:
            tier = "Sufficient Data"
        else:
            tier = "Low Data"

        actor["sufficiency_tier"] = tier
        tier_counts[tier] += 1

    return tier_counts


def select_candidate_actors(actor_list, median_tech, median_soft):
    """
    Filter qualified candidate actors and rank top 5-8 by composite_score.
    Filter: tech_count >= median_tech AND soft_count >= median_soft AND both > 0
    """
    qualified = [
        a for a in actor_list
        if a["unique_technique_count"] >= median_tech
        and a["unique_software_count"] >= median_soft
        and a["unique_technique_count"] > 0
        and a["unique_software_count"] > 0
    ]

    qualified.sort(
        key=lambda x: (
            x["composite_score"],
            x["unique_technique_count"],
            x["unique_software_count"],
            x["actor_name"]
        ),
        reverse=True
    )

    total_qualified = len(qualified)
    if total_qualified >= 5:
        target_count = min(8, max(5, total_qualified))
    else:
        target_count = total_qualified

    recommended = []
    for rank, actor in enumerate(qualified[:target_count], start=1):
        rec_actor = dict(actor)
        rec_actor["recommendation_rank"] = rank
        rec_actor["recommendation_reason"] = (
            f"Ranked #{rank} with {actor['unique_technique_count']} unique techniques "
            f"and {actor['unique_software_count']} software objects "
            f"({actor['malware_count']} malware, {actor['tool_count']} tools; "
            f"composite score: {actor['composite_score']}), exceeding dataset median benchmarks "
            f"(technique median: {median_tech}, software median: {median_soft})."
        )
        recommended.append(rec_actor)

    return qualified, recommended


def save_actor_statistics(actor_list):
    """Save full actor statistics table to CSV."""
    OUTPUT_STATS_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "actor_stix_id",
        "actor_name",
        "unique_technique_count",
        "unique_software_count",
        "malware_count",
        "tool_count",
        "total_relationship_count",
        "sufficiency_tier"
    ]

    with open(OUTPUT_STATS_CSV, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for actor in actor_list:
            writer.writerow({
                "actor_stix_id": actor["actor_stix_id"],
                "actor_name": actor["actor_name"],
                "unique_technique_count": actor["unique_technique_count"],
                "unique_software_count": actor["unique_software_count"],
                "malware_count": actor["malware_count"],
                "tool_count": actor["tool_count"],
                "total_relationship_count": actor["total_relationship_count"],
                "sufficiency_tier": actor["sufficiency_tier"]
            })


def save_recommended_candidate_actors(recommended_actors):
    """Save recommended candidate actors to CSV."""
    OUTPUT_RECOMMENDED_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "actor_stix_id",
        "actor_name",
        "unique_technique_count",
        "unique_software_count",
        "malware_count",
        "tool_count",
        "total_relationship_count",
        "composite_score",
        "recommendation_rank",
        "recommendation_reason"
    ]

    with open(OUTPUT_RECOMMENDED_CSV, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for actor in recommended_actors:
            writer.writerow({
                "actor_stix_id": actor["actor_stix_id"],
                "actor_name": actor["actor_name"],
                "unique_technique_count": actor["unique_technique_count"],
                "unique_software_count": actor["unique_software_count"],
                "malware_count": actor["malware_count"],
                "tool_count": actor["tool_count"],
                "total_relationship_count": actor["total_relationship_count"],
                "composite_score": actor["composite_score"],
                "recommendation_rank": actor["recommendation_rank"],
                "recommendation_reason": actor["recommendation_reason"]
            })


def save_comparison_summary(summary_data):
    """Save dataset summary and statistics to JSON."""
    OUTPUT_SUMMARY_JSON.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_SUMMARY_JSON, "w", encoding="utf-8") as file:
        json.dump(summary_data, file, indent=4)


def perform_validation(actor_list, tier_counts, qualified, recommended,
                       actor_tech_rows_count, actor_soft_rows_count):
    """Perform validation checks on the processed data."""
    validation_results = {}

    total_actors = len(actor_list)
    validation_results["total_actors_evaluated"] = total_actors
    validation_results["threat_groups_coverage_valid"] = (total_actors == 176)

    # Check malware + tool == unique software
    software_breakdown_valid = True
    for a in actor_list:
        if a["malware_count"] + a["tool_count"] != a["unique_software_count"]:
            software_breakdown_valid = False
            break
    validation_results["software_breakdown_valid"] = software_breakdown_valid

    # Check mutually exclusive tiers sum
    sum_tiers = sum(tier_counts.values())
    validation_results["tier_sum_equals_total_actors"] = (sum_tiers == total_actors)

    # Check qualified and recommended relationships
    qualified_stix_ids = {a["actor_stix_id"] for a in qualified}
    rec_stix_ids = {a["actor_stix_id"] for a in recommended}
    validation_results["recommended_subset_of_qualified"] = rec_stix_ids.issubset(qualified_stix_ids)

    # Check sequential ranks
    ranks = [a["recommendation_rank"] for a in recommended]
    expected_ranks = list(range(1, len(recommended) + 1))
    validation_results["sequential_unique_ranks"] = (ranks == expected_ranks)

    # Check recommended count bounds (5 to 8)
    if len(qualified) >= 5:
        validation_results["recommended_count_valid"] = (5 <= len(recommended) <= 8)
    else:
        validation_results["recommended_count_valid"] = (len(recommended) == len(qualified))

    validation_results["input_actor_tech_rows"] = actor_tech_rows_count
    validation_results["input_actor_soft_rows"] = actor_soft_rows_count

    return validation_results


def main():
    print("Loading actor and relationship data...")
    actor_list, actor_tech_rows_count, actor_soft_rows_count = load_actor_data()

    print(f"Total threat groups evaluated: {len(actor_list)}")

    tech_counts = [a["unique_technique_count"] for a in actor_list]
    soft_counts = [a["unique_software_count"] for a in actor_list]
    total_counts = [a["total_relationship_count"] for a in actor_list]

    print("Computing dataset distribution statistics...")
    tech_stats = calculate_distribution_stats(tech_counts)
    soft_stats = calculate_distribution_stats(soft_counts)
    total_stats = calculate_distribution_stats(total_counts)

    print("Classifying data sufficiency tiers...")
    tier_counts = classify_sufficiency_tiers(
        actor_list,
        tech_stats["mean"],
        tech_stats["median"],
        soft_stats["mean"],
        soft_stats["median"]
    )

    print("Selecting candidate threat actors...")
    qualified, recommended = select_candidate_actors(
        actor_list,
        tech_stats["median"],
        soft_stats["median"]
    )

    print("Saving output files...")
    save_actor_statistics(actor_list)
    save_recommended_candidate_actors(recommended)

    summary_data = {
        "total_active_actors": len(actor_list),
        "input_relationship_rows": {
            "actor_technique_rows": actor_tech_rows_count,
            "actor_software_rows": actor_soft_rows_count
        },
        "distribution_statistics": {
            "technique_counts": tech_stats,
            "software_counts": soft_stats,
            "total_relationship_counts": total_stats
        },
        "sufficiency_classification": tier_counts,
        "qualified_candidate_count": len(qualified),
        "recommended_candidate_count": len(recommended)
    }

    save_comparison_summary(summary_data)

    print("Performing validation checks...")
    validation = perform_validation(
        actor_list,
        tier_counts,
        qualified,
        recommended,
        actor_tech_rows_count,
        actor_soft_rows_count
    )

    print("\n=== EXECUTION SUMMARY ===")
    print(f"Total Active Actors: {len(actor_list)}")
    print(f"Technique Stats: {tech_stats}")
    print(f"Software Stats:  {soft_stats}")
    print(f"Total Rel Stats: {total_stats}")
    print(f"Sufficiency Tiers: {tier_counts}")
    print(f"Qualified Candidates: {len(qualified)}")
    print(f"Recommended Candidates: {len(recommended)}")
    print("\nTop Recommended Candidates:")
    for a in recommended:
        print(f"  #{a['recommendation_rank']} {a['actor_name']} (STIX ID: {a['actor_stix_id']}): "
              f"{a['unique_technique_count']} techniques, {a['unique_software_count']} software, "
              f"composite score: {a['composite_score']}")

    print("\nValidation Results:")
    for k, v in validation.items():
        print(f"  {k}: {v}")

    print("\nGenerated output files:")
    print("  data/processed/mitre/actor_statistics.csv")
    print("  data/processed/mitre/actor_comparison_summary.json")
    print("  data/processed/mitre/recommended_candidate_actors.csv")


if __name__ == "__main__":
    main()
