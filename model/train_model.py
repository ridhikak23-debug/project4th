import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib
import os

# ✅ Create model folder if missing
os.makedirs("model", exist_ok=True)

# ✅ Dummy training data
data = {
    'size': [12345, 54321, 22222, 11111],
    'num_dll': [5, 3, 2, 4],
    'num_sections': [3, 4, 2, 5],
    'entropy': [7.2, 6.5, 5.9, 8.1],
    'api_calls': [120, 98, 150, 200],
    'is_signed': [1, 0, 1, 0],
    'label': [1, 0, 1, 0]  # 1 = Malicious, 0 = Benign
}

df = pd.DataFrame(data)
X = df.drop('label', axis=1)
y = df['label']

# ✅ Train model
model = RandomForestClassifier()
model.fit(X, y)

# ✅ Save model
joblib.dump(model, 'model/malware_model.pkl')

# ✅ Save features
with open('model/feature_columns.txt', 'w') as f:
    for col in X.columns:
        f.write(col + '\n')

print("✅ Model trained and saved successfully.")
