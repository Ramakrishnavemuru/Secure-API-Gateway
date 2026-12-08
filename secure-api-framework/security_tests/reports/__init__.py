from collections import Counter


def summarize(run, results):
    outcomes = Counter(row["outcome"] for row in results)
    categories = Counter((row["classification"] or "Unclassified") for row in results if row["outcome"] == "weakness_detected")
    return {
        "run_id": run["id"], "status": run["status"], "started_at": run["started_at"],
        "duration_ms": run["duration_ms"], "scenarios": run["scenarios"],
        "total_checks": len(results), "passed_checks": sum(bool(row["passed"]) for row in results),
        "outcomes": dict(outcomes), "local_lab_observations_by_category": dict(categories),
        "results": results,
    }
