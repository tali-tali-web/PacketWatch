# PacketWatch

PacketWatch is a custom web dashboard for comparing normal and malicious-labeled network traffic in
UNSW-NB15. A custom HTML, CSS, and JavaScript interface is served by a FastAPI backend. The Dashboard
opens on the filterable flow log with a compact dataset summary. The Research tab groups class balance,
packet-count charts, statistical results, and supporting traffic characteristics.

## Run

```bash
pip install -r requirements.txt
python app.py
```

Open `http://localhost:8501`. In a remote VS Code workspace, forward port `8501` from the Ports panel.

## Data

Place UNSW-NB15 CSV files next to `app.py` or in `data/`. The app normalizes column names, validates
required fields and numeric values, and only combines eligible files whose column sets match. Duplicate
rows are removed (ignoring the dataset ID). The dashboard reports the loaded record count rather than
assuming a fixed dataset size. This checkout currently contains the testing set only, so its live
analysis covers 55,945 records; add the matching training CSV to analyze both sets together. Without
valid data, the app displays clearly labeled synthetic demo data.

## Analysis

The primary analysis variable is `spkts + dpkts` for labels 0 (normal) and 1 (malicious-labeled).
The dashboard reports each class's count, mean, median, standard deviation, minimum, and maximum.
It performs one Welch two-tailed independent-samples t-test, reports Cohen's d and a confidence
interval, and defaults to α = 0.05. Charts compare the class proportions, mean and median packet
counts, packet distributions and percentile ranges, and common protocols. The dashboard also compares
median duration and bytes sent and received.

Pandas and NumPy support data processing, and SciPy provides statistical calculations. FastAPI serves
the analysis API and static dashboard assets; Uvicorn runs the server.

## Limitations

UNSW-NB15 contains simulated attacks and an artificial class balance. Flows may not be independent;
results describe this dataset and do not establish packet count as a useful detection feature.

## Citations

- Moustafa, N., & Slay, J. (2015). UNSW-NB15: A comprehensive data set for network intrusion detection systems. MilCIS, IEEE.
- Moustafa, N., & Slay, J. (2016). The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set. Information Security Journal: A Global Perspective, 1-14.
