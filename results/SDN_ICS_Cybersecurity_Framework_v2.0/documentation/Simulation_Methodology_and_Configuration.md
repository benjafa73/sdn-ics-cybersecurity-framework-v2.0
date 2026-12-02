# Simulation Methodology and Configuration

## 1. Introduction

This document describes the methodology, configuration and experimental assumptions used in Version 2.0 of the MATLAB-based SDN cybersecurity framework for Industrial Control Systems (ICS).

The simulation evaluates the ability of the proposed SDN-Sec framework to detect and mitigate selected network-based attacks while maintaining legitimate industrial communication performance.

The model is implemented in MATLAB and uses simulated network traffic, controller behaviour and communication-resource constraints. It is not a physical SDN or industrial control testbed.

## 2. Experimental Design

The simulation uses a discrete-time model with the following principal settings:

| Parameter | Value |
|---|---:|
| Simulation duration | 120 seconds |
| Time step | 0.01 seconds |
| Attack start | 45 seconds |
| Attack end | 90 seconds |
| Monte Carlo runs | 30 |
| Base random seed | 2026 |
| PLC communication capacity | 1,000 packets/second |
| PLC buffer capacity | 200 packets |
| Statistics polling interval | 0.5 seconds |
| Statistics evaluation window | 1 second |
| HMI polling frequency | 10 Hz |
| HMI response deadline | 50 ms |

The principal experiments use 30 Monte Carlo runs. Baseline and SDN-Sec evaluations use paired traffic conditions to support a fair comparison.

## 3. Network Model

The simulated ICS network includes the following logical hosts:

| Host | IP address | Role |
|---|---|---|
| HMI | 10.0.0.1 | Human-Machine Interface |
| PLC | 10.0.0.2 | Programmable Logic Controller |
| Engineering Workstation | 10.0.0.3 | Engineering and maintenance host |
| Attacker | 10.0.0.100 | Malicious traffic source |

The PLC communication path is modelled as a bottleneck with a service capacity of 1,000 packets per second and a buffer capacity of 200 packets.

The model includes propagation and processing delays, statistics collection delays, controller processing load and flow-table resource constraints.

## 4. Legitimate Traffic Model

Legitimate industrial communication includes HMI polling, Modbus/TCP transactions, HTTP requests and engineering workstation activity.

The HMI generates polling traffic at 10 requests per second.

Modbus/TCP transactions are represented using two packet-equivalents per transaction, while HTTP requests are represented using six packet-equivalents per request.

Additional engineering workstation activity includes Modbus/TCP requests, HTTP requests, bulk traffic bursts and occasional inventory scanning.

These traffic sources provide background network activity against which the attack scenarios are evaluated.

## 5. Attack Scenarios

Four attack scenarios are modelled.

| Attack | Configured traffic characteristics |
|---|---|
| TCP port scan | 300 probes/second |
| Modbus/TCP flood | 600 transactions/second |
| Spoofed TCP SYN flood | 4,000 SYN packets/second, with 60% spoofed |
| HTTP flood | 200 requests/second |

The attacks are introduced during the configured attack interval of 45–90 seconds.

## 6. Detection Framework

The detection mechanism evaluates statistics collected from the simulated switch. It does not receive attack ground-truth labels.

Statistics are polled every 0.5 seconds and evaluated using a 1-second window.

Five detection rules are implemented:

| Rule | Detection purpose |
|---|---|
| R1 | Detects excessive distinct TCP port attempts |
| R2 | Detects abnormal SYN activity combined with low connection completion |
| R3 | Detects excessive Modbus/TCP activity |
| R4 | Detects excessive HTTP request activity |
| R5 | Detects abnormal aggregate PLC-directed SYN activity and half-open connection behaviour |

The same configured threshold set is applied across the attack scenarios. Threshold sensitivity experiments evaluate the effects of scaling the detection thresholds.

## 7. Whitelist and Response Policy

The HMI and Engineering Workstation are configured as whitelisted hosts.

The whitelist is response-oriented rather than detection-exempting. Whitelisted hosts remain subject to monitoring and detection. However, alarms associated with these hosts trigger an alert-only response rather than automatic blocking.

The attacker is not whitelisted.

This policy is also examined through a compromised-whitelisted-host experiment involving the Engineering Workstation.

## 8. Mitigation Mechanism

The SDN-Sec response mechanism uses source-specific traffic filtering and SYN-rate limiting.

The model includes controller processing, communication and switch flow-programming delays.

The FlowMod delay comprises:

- Controller processing component: 2 ms
- Communication component: 1.5 ms
- Switch programming component: 9 ms

A SYN-rate limiting mechanism caps the configured destination SYN rate at 100 packets per second.

Mitigation effectiveness is evaluated by examining the proportion of attack traffic suppressed following the response.

## 9. Comparative Evaluation

Three operating modes are evaluated:

1. Baseline: network operation without the proposed SDN-Sec mitigation.
2. Static ACL: operation using predefined access-control rules.
3. SDN-Sec: operation using statistics-based detection and dynamic mitigation.

The comparison considers legitimate HMI communication and network security performance.

The principal evaluation metrics include:

- Detection rate and true positive rate (TPR).
- False positive rate (FPR).
- Detection latency.
- Time to mitigation.
- Correct attack classification.
- Attack traffic removed.
- HMI packet delivery and packet loss.
- HMI response time and deadline misses.
- Controller CPU utilisation.
- Peak switch flow-table occupancy.
- Flow-table saturation time.
- False-alarm events per monitored-channel hour.

## 10. Supplementary Experiments

The simulation includes supplementary experiments to evaluate the framework under different operating conditions.

These include:

- Detection threshold sensitivity.
- Attack-rate sensitivity.
- Static ACL individual-run comparisons.
- Compromised-whitelisted-host behaviour.

The supplementary results are exported in Excel and CSV formats to support further analysis.

## 11. Reproducibility

The simulation uses a fixed base random seed of 2026 and 30 Monte Carlo runs for the principal evaluation.

The MATLAB source code is provided in the `src` directory. Figures and numerical results are provided in the `results` directory.

Researchers should retain the original parameter settings when reproducing the reported experiments. Any changes to the source code, traffic assumptions, thresholds or mitigation policies should be documented.

## 12. Limitations

The simulation represents a defined mathematical and computational model of an SDN-enabled ICS network. It does not constitute a physical implementation or deployment.

Traffic generation, controller behaviour, network delays and mitigation responses are simulated. Consequently, the reported performance results are specific to the model assumptions and configured experimental conditions.

Physical SDN testbed evaluation and testing with representative industrial hardware would provide additional evidence of real-world applicability.

---

**Software:** SDN ICS Cybersecurity Framework  
**Version:** 2.0  
**Implementation:** MATLAB  
**Institution:** The University of Zambia  
**Authors:** Mupatiwa Zulu and Lukumba Phiri