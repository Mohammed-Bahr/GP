with open('C:/Users/User/Desktop/GP/src/autonomous_soc/evaluation/metrics.py', 'r') as f:
    content = f.read()

old = '''__all__ = [
    "DetectionMetrics",
    "Tier1Metrics",
    "InvestigationMetrics",
    "OperationalMetrics",
    "EvaluationEngine",
]'''

new = '''__all__ = [
    "MetricResult",
    "DetectionMetrics",
    "Tier1Metrics",
    "InvestigationMetrics",
    "OperationalMetrics",
    "EvaluationEngine",
]'''

if old in content:
    content = content.replace(old, new)
    with open('C:/Users/User/Desktop/GP/src/autonomous_soc/evaluation/metrics.py', 'w') as f:
        f.write(content)
    print('Fixed!')
else:
    print('Pattern not found')