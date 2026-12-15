# What are precision and recall?

Precision and recall, here, describe the dedup against a human labelling. They are pair counts. A pair is two results. A gold pair is two results a person put in the same issue. A predicted pair is two results the tool put in the same cluster.

## A simple example

The labelled fixtures have 20 gold pairs. The tool predicted 19 pairs. 18 of those were gold. Precision is 18/19 = 0.947368. Recall is 18/20 = 0.900000. One predicted pair was wrong (a false pair). Two gold pairs were missed.

```bash
sarif-merge eval fixtures/labelled/clusters.json
```

```text
gold_pairs 20
predicted_pairs 19
true_positive_pairs 18
precision 0.947368 (18/19)
recall 0.900000 (18/20)
f1 0.923077
gold_clusters 20
predicted_clusters 21
exact_cluster_matches 16
```

A singleton cluster adds a cluster and no pairs. F1 is the harmonic mean of precision and recall.

## Why it matters

A high precision means a joined row is usually one issue. A high recall means most issues that a person would join did get joined. This tool's fixture precision is the number to quote when someone asks how often it over-merges on the hand-written set: 1 false pair out of 19 predicted pairs. The lab measured a second time, on real scanner output, with the default map: 0 false pairs out of 55 predicted pairs, and recall 0.901639 (55/61). See [VALIDATION.md](../../VALIDATION.md).

`--map starter` is the short list. On the same lab it predicts 1 pair, all true, and misses 60. That recall is why the reviewed ids are the default. The six pairs the default map still misses are adjacent lines. Joining those would also join neighbours that are different statements, so the default map does not.
