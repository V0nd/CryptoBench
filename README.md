# CryptoBench

Benchmarks classical and post-quantum cryptographic algorithms.

## How to use

Install following libraries (works without matplotlib too, program will output only raw data):

```
pip install "cryptography>=50" matplotlib
```

Run the measurements - writes `raw.csv`, tables and graphs (last two only if matplotlib installed) to the given folder:

```
python my_project.py results/run-1
```
