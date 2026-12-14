# Project KDN — Multi-ISP Field Measurement Kit (Paper Evaluation)

Zero-dependency Python 3.10+ measurement runner (`run_isp_study.py`) and cross-ISP aggregator (`aggregate_reports.py`) for collecting real, privacy-sanitized empirical data across Windows, Linux, and Rooted Android (Termux / `su`).

## Privacy & Ethics First
- **Zero PII**: Never records public IP, local LAN IP, hostname, username, MAC address, or proxy credentials.
- **Benign Default Targets**: Probes standard infrastructure endpoints (`cp.cloudflare.com`, `example.com`, `github.com`, `en.wikipedia.org`, `www.google.com`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`).
- **Inspectable Output**: Every run writes both a SHA-256-checksummed `.json` report and a 1-page `.md` summary so you can inspect every line before sharing.

## Quickstart (Run on Each ISP)

### 1. Basic DPI / DNS / QUIC Field Study (takes ~30–60s)
Run on each network with an anonymous ISP label and time tag:

```bash
python3 paper/field_eval/run_isp_study.py --isp mci-lte --tag day1-evening
python3 paper/field_eval/run_isp_study.py --isp irancell-5g --tag day1-evening
python3 paper/field_eval/run_isp_study.py --isp shatel-adsl --tag day1-evening
python3 paper/field_eval/run_isp_study.py --isp tci-fiber --tag day1-evening
```

### 2. Real-Core Transport Benchmarks (`xray`, `sing-box`, `hysteria2`, `obfs4`)
Start your local proxy cores on local SOCKS5 ports (see `endpoints.example.json`), then run:

```bash
python3 paper/field_eval/run_isp_study.py \
  --isp mci-lte \
  --tag day1-cores \
  --endpoints-file paper/field_eval/endpoints.example.json \
  --rounds 5
```

### 3. Aggregate Reports into Paper Tables (Markdown + LaTeX)
Once you have reports from 2+ ISPs in `kdn_field_reports/`:

```bash
python3 paper/field_eval/aggregate_reports.py \
  --reports-dir kdn_field_reports \
  --out-dir paper_tables
```

This verifies every report's SHA-256 checksum, enforces `evidence_type == "live_isp_measurement"`, compares **Round-Robin**, **Stationary UCB1**, and **KDN Discounted UCB** on your real traces, and generates `isp_summary_table.tex` for the manuscript.
