# Cyware Intel Exchange - Analytics rules

Scheduled analytics rules on the Cyware Intel Exchange (CTIX) indicators in Microsoft Sentinel. Every rule queries only the `ThreatIntelIndicators` table, and only the rows of the Cyware Intel Exchange data connector (`SourceSystem == "CywareIntelExchange"`). No other table or log source is needed.

| Rule | Fires when | Severity |
|---|---|---|
| [New high-risk indicator](CywareIntelExchange_NewHighRiskIndicator.yaml) | A new active indicator has a CTIX score of 80 or more | High (score 90 or more), Medium (80-89) |
| [Spike in new high-risk indicators](CywareIntelExchange_HighRiskIndicatorSpike.yaml) | New high-risk indicators (CTIX score 80 or more) in the last day are at least 3 times the daily average of the previous 7 days, and at least 10 | Medium |
| [Indicator rescored to high risk](CywareIntelExchange_IndicatorRescoredHighRisk.yaml) | The CTIX score of an active indicator rose from below 50 (or no score) to 80 or more | Medium |
| [Cleared indicator active again](CywareIntelExchange_ClearedIndicatorActiveAgain.yaml) | An allowlisted, deprecated, false-positive or revoked indicator is active again, with a CTIX score of 50 or more | Medium |
| [High-risk indicator cleared](CywareIntelExchange_HighRiskIndicatorCleared.yaml) | An indicator with a CTIX score of 80 or more was allowlisted, deprecated, marked as a false positive or revoked | Informational |

All rules look back 14 days. The indicator rules run every hour and create one alert per indicator, with the indicator mapped as an IP, DNS, URL or file hash entity, and the CTIX ID, CTIX score, TLP, tags and sources as custom details. The spike rule runs once a day and creates one alert with the number of new high-risk indicators, the daily average and up to 10 examples.

## Settings

The thresholds are set with `let` statements at the start of each query. To change them, edit the rule after enabling it (Microsoft Sentinel → Analytics → the rule → Edit → Set rule logic):

| Rule | Setting | Default |
|---|---|---|
| New high-risk indicator | `minScore`, `highScore` | 80, 90 |
| New high-risk indicator | `maxIndicatorAge`: only indicators created in CTIX within this period are reported | 7 days |
| Spike in new high-risk indicators | `minScore`, `spikeFactor`, `minCount`, `baselineDays` | 80, 3, 10, 7 days |
| Spike in new high-risk indicators | `maxIndicatorAge`: an indicator counts as new when it was created in CTIX at most this long before it first arrived | 7 days |
| Indicator rescored to high risk | `lowScore`, `highScore` | 50, 80 |
| Cleared indicator active again | `minScore` | 50 |
| High-risk indicator cleared | `minScore` | 80 |

## How the rules work

- **CTIX score and status** come from the CTIX fields that the data connector stores with each indicator (`Data.extensions`): `ctix_score`, and `is_whitelist`, `is_deprecated`, `is_false_positive` and `is_revoked` for the cleared state. Rows without these fields are skipped.
- **New indicator:** the indicator's first row in the last 14 days arrived in the last hour. Microsoft Sentinel writes unchanged indicators to the table again every week, so an existing indicator always has an older row and is not reported again. `maxIndicatorAge` keeps the first run of the data connector from reporting the whole feed.
- **Spike:** counts the new high-risk indicators by the day their first row arrived. Indicators created in CTIX more than `maxIndicatorAge` before they first arrived are not counted, so the weekly re-publish does not count as new.
- **Changes (rescored, active again, cleared):** each row that arrived in the last hour is compared with the previous row of the same indicator. A weekly re-publish of an unchanged indicator equals its previous row, so it does not raise an alert.
- **Active:** not allowlisted, deprecated, a false positive or revoked, and not expired (`ValidUntil`).

## Requirements

- The Cyware Intel Exchange data connector sends indicators to Microsoft Sentinel (`ThreatIntelIndicators` table, source `CywareIntelExchange`).
