# What is a SARIF file?

SARIF is a JSON format for static-analysis results. The version this tool reads is 2.1.0. OASIS publishes the schema. A scanner writes a SARIF file instead of, or as well as, its own text report. GitHub code scanning accepts that file as an upload.

## A simple example

A file has a version and one or more runs. A run belongs to one tool and holds results. A result has a rule id, a message, and a location (file plus line):

```json
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "Bandit"}},
      "results": [
        {
          "ruleId": "B608",
          "message": {"text": "Possible SQL injection."},
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {"uri": "src/api/orders.py"},
                "region": {"startLine": 42}
              }
            }
          ]
        }
      ]
    }
  ]
}
```

The fixtures in `fixtures/producers/` are complete examples of that shape. They were written for this repository. They are not captured output from a private codebase.

## Why it matters

Tools can share a file format and still disagree on the rule id for one bug. The merge has to decide which of those ids name the same finding. The schema check (`sarif-merge validate`) tells you the file is shaped like SARIF 2.1.0. It does not tell you the finding is a true positive.

The schema used here is the OASIS file stored at `src/sarif_merge/data/sarif-schema-2.1.0.json`. It is not downloaded at runtime. Its copyright is OASIS Open, not Apache-2.0. See `NOTICE`.
