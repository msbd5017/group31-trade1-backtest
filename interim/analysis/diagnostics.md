# Post-hoc diagnostics

Derived from the frozen `results/` files; nothing in `results/` is modified.
Full descriptive window, 5 bp one-way cost, one-day execution lag, zero cash return.

## Cash exposure and stop episodes

| Portfolio | Turnover | Avg cash | Stop episodes (10%) | Re-entries | Avg cash with stop |
| --- | ---: | ---: | ---: | ---: | ---: |
| SPY buy-and-hold | 0.00 | 0.00% | 10 | 10 | 6.96% |
| Equal weight | 0.31 | 0.00% | 8 | 8 | 5.57% |
| Time-series momentum | 1.42 | 29.35% | 4 | 4 | 31.08% |
| Inverse volatility | 0.94 | 0.00% | 6 | 6 | 4.18% |

## Forward 20-session return after a 10% stop liquidation

| Portfolio | Liquidations | Mean forward return without stop | Share positive |
| --- | ---: | ---: | ---: |
| SPY buy-and-hold | 10 | 0.13% | 60% |
| Equal weight | 8 | 3.68% | 88% |
| Time-series momentum | 4 | 4.07% | 100% |
| Inverse volatility | 6 | 3.65% | 67% |

## Cost drag at 25 bp

| Portfolio | Turnover | Observed CAGR change | Turnover-implied drag |
| --- | ---: | ---: | ---: |
| SPY buy-and-hold | 0.00 | +0.000 pp | -0.000 pp |
| Equal weight | 0.31 | -0.085 pp | -0.077 pp |
| Time-series momentum | 1.42 | -0.377 pp | -0.355 pp |
| Inverse volatility | 0.94 | -0.258 pp | -0.235 pp |

## Concentration of the three portfolio rules

| Portfolio | Avg daily max weight | 95th percentile | Maximum | Days above 40% |
| --- | ---: | ---: | ---: | ---: |
| Equal weight | 17.16% | 17.91% | 21.68% | 0 |
| Time-series momentum | 15.97% | 17.78% | 20.30% | 0 |
| Inverse volatility | 22.32% | 27.47% | 29.40% | 0 |

## Paired block-bootstrap Sharpe differences

| Comparison | Observed difference | 95% interval | Share of draws > 0 |
| --- | ---: | ---: | ---: |
| Inverse volatility minus Equal weight (primary) | +0.0221 | [-0.0527, +0.1002] | 71.4% |
| Inverse volatility minus Time-series momentum (secondary) | +0.1917 | [-0.1163, +0.5022] | 88.9% |
| Equal weight minus Time-series momentum (secondary) | +0.1695 | [-0.1350, +0.4688] | 86.0% |

Method: circular block bootstrap on paired daily net returns, 20-session blocks, 10,000 replications, seed 5017.
The diagnostics are post-hoc. The primary comparison was designated before the bootstrap but after the point estimates were observed, so it is not a pre-registered test. The two secondary comparisons are descriptive.
