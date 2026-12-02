# Commands used:

### ALL MONITORING
```cmd
py grapher.py --cat "Idle, Moderate, Stressed" --val "25.90,16.48,31.76,80.77" --title "System CPU comparison (Idle)" --label_x "Scenarios" --label_y "Percentage" --ymin 0 --ymax 100
py grapher.py --cat "Idle, Moderate, Stressed" --val "0.12,0.50,0.97,2.46" --title "Sysmon CPU comparison (All monitoring)" --label_x "Scenarios" --label_y "Percentage" --ymin 0 --ymax 5
```