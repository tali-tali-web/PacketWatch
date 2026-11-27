# PacketWatch

PacketWatch is a network-security research dashboard comparing normal and malicious-labeled
connections in UNSW-NB15. It focuses on whether total packet counts (`spkts + dpkts`) differ
between the two traffic classes; it is an exploratory statistical analysis, not an intrusion
detection system.

## Research question

Is there a statistically significant difference in the average total packet count between normal and
malicious-labeled UNSW-NB15 connections?

- **H₀:** The two groups have equal average total packet counts.
- **H₁:** The two group averages differ.
- **Default significance level:** α = 0.05.

The analysis reports each class's record count, mean, median, minimum, maximum, and sample standard
deviation. It uses a two-sided Welch independent-samples t-test, which does not assume equal group
variances, and Cohen's d to describe effect size.

## Dashboard

The custom HTML, CSS, and JavaScript interface is served by FastAPI and reads from `/api/dashboard`.
The Dashboard tab contains a filterable, scrollable flow log. The Research tab includes class
proportions, mean and median packet comparisons, packet-count distributions and percentile ranges,
connection duration, sent and received bytes, protocol composition, and the test result.

Flow search covers packet counts, duration, bytes, protocol, traffic class, and attack category.
The significance level can be changed in the analysis panel.

## Data

Place the UNSW-NB15 training and testing CSV files beside `app.py` or in `data/`. The loader
normalizes column names, checks required fields and numeric values, skips files with mismatched
schemas, combines eligible files, and removes duplicate records. The dashboard calculates the
combined record count from the files loaded; it does not assume a fixed dataset size.

No UNSW-NB15 CSV files are included in this checkout. Until valid files are provided, the API serves
a clearly labeled synthetic demo sample. Do not interpret demo results as findings about UNSW-NB15.

## Run

```bash
pip install -r requirements.txt
python app.py
```

Open `http://localhost:8501`. In a remote VS Code workspace, forward port `8501` from the Ports
panel.

Pandas and NumPy support data processing, SciPy provides statistical calculations, and Uvicorn runs
the FastAPI application.

## Limitations

UNSW-NB15 includes simulated attacks, and traffic records may not be independent. Results describe
the loaded dataset and do not establish packet count as a standalone detection feature or guarantee
performance in other network environments.

## Citations

- Moustafa, N., & Slay, J. (2015). UNSW-NB15: A comprehensive data set for network intrusion detection systems. MilCIS, IEEE.
- Moustafa, N., & Slay, J. (2016). The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set. Information Security Journal: A Global Perspective, 1-14.
