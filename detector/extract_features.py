import os

def extract_features(file_path):
    return {
        'size': os.path.getsize(file_path),
        'num_dll': 5,
        'num_sections': 3,
        'entropy': 7.2,
        'api_calls': 120,
        'is_signed': 1
    }
