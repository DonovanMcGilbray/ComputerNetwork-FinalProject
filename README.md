# Project 2 - SubnetLab (Address Planner and Forwarding Calculator)

Student ID: .......42 (X = 42)

## Help and sources
- I used AI to create test_subnetlab.py and routes.csv
- I used the modules to help create the functions for subnet info, same-subnet decisions, VLSM planner, longest-prefix match, and IPv6 helpers
- Only the Python standard library is used for argparse, csv, and ipaddress in tests

## How to run (from the code/ folder)
    python3 subnetlab.py info 172.16.20.77/27
    python3 subnetlab.py same 192.168.5.10 192.168.5.200 25
    python3 subnetlab.py vlsm --x 42
    python3 subnetlab.py vlsm --x 42 --extra Guest:40000 --extra Labs:30000   # overflow demo
    python3 subnetlab.py lookup --routes routes.csv 10.1.2.200 8.8.8.8
    python3 subnetlab.py v6 compress|expand|same64|eui64 <values>
    python3 subnetlab.py hostcheck 192.168.86.224 255.255.255.0 192.168.86.1
    python3 -m unittest -v        # 35 tests, compared with ipaddress

(On Windows use `python` or `py` instead of `python3`.)

## Layout
    code/      subnetlab.py, test_subnetlab.py, routes.csv
    evidence/  sample_output.txt, test_run.txt,
               os_routing_table.txt, screenshots/
    plan/      addressing_plan.md, topology.png
    report/    report.pdf, demo_notes.md