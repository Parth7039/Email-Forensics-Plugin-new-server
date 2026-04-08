import pandas as pd
import re
import os
import hashlib  # <-- ADDED (Required for VirusTotal)
import base64   # <-- ADDED (Required for decoding attachments)
import requests # <-- ADDED (Required for API calls)
from flask import Flask, request, jsonify
from flask_cors import CORS
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import SVC  

app = Flask(__name__)
CORS(app)

# --- PASTE YOUR API KEY HERE ---
VT_API_KEY = "8ee233ecca0db9f1d2919cb2ea30d4bf093a4af733bc539cb87abbe9a91cecfc"

# Global variables
vectorizer = None
model = None

def train_model():
    global vectorizer, model
    print("Loading datasets and training SVM model (this may take a few seconds)...")
    
    # 1. Load the base dataset (Local relative path)
    df = pd.read_csv('emails.csv')
    
    # 2. Merge user feedback data if it exists (Local relative path)
    if os.path.isfile('feedback_data.csv'):
        try:
            feedback_df = pd.read_csv('feedback_data.csv')
            df = pd.concat([df, feedback_df], ignore_index=True)
            print(f"--> Added {len(feedback_df)} user feedback samples.")
        except Exception as e:
            print("Error loading feedback_data.csv:", e)

    # 3. Vectorize Text 
    vectorizer = TfidfVectorizer(stop_words='english', max_features=10000)
    X = vectorizer.fit_transform(df['Message'])
    y = df['Category'].map({'ham': 0, 'spam': 1})

    # 4. Train the Support Vector Machine 
    model = SVC(kernel='linear', probability=True, random_state=42)
    model.fit(X, y)
    print("--> SVM Model training complete and ready for high-accuracy scanning!")

# Run training once when the server starts
train_model()

def extract_forensics(text):
    url_pattern = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
    urls = url_pattern.findall(text)
    
    vec = vectorizer.transform([text])
    feature_names = vectorizer.get_feature_names_out()
    sorted_items = vec.tocoo()
    
    keywords = []
    for index, value in zip(sorted_items.col, sorted_items.data):
        if value > 0.15:
            keywords.append((feature_names[index], value))
    
    keywords.sort(key=lambda x: x[1], reverse=True)
    top_keywords = [kw[0] for kw in keywords[:5]]
    
    return {
        "urls": urls,
        "keywords": top_keywords,
        "potential_phishing": len(urls) > 0
    }

@app.route('/scan_attachment', methods=['POST'])
def scan_attachment():
    data = request.json
    filename = data.get('filename')
    filedata_base64 = data.get('filedata')
    
    if not filedata_base64:
        return jsonify({"error": "No file data received"}), 400

    try:
        # Decode the file from the extension
        file_bytes = base64.b64decode(filedata_base64)
        
        # Calculate the SHA-256 Hash of the file
        file_hash = hashlib.sha256(file_bytes).hexdigest()
        
        # Ask VirusTotal if this file is malicious
        headers = {"x-apikey": VT_API_KEY}
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        response = requests.get(url, headers=headers)
        
        if response.status_code == 200:
            # File is known to VirusTotal
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious_count = stats.get('malicious', 0)
            suspicious_count = stats.get('suspicious', 0)
            
            is_safe = malicious_count == 0 and suspicious_count == 0
            
            return jsonify({
                "status": "found",
                "is_safe": is_safe,
                "malicious_engines": malicious_count,
                "total_engines": sum(stats.values())
            })
        elif response.status_code == 404:
            # File is entirely new/unknown
            return jsonify({
                "status": "unknown",
                "message": "File is unknown to VirusTotal. Proceed with caution."
            })
        else:
            return jsonify({"error": f"VT API Error: {response.status_code}"}), 500
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.json
    email_text = data.get('text', '')
    
    if not email_text:
         return jsonify({"error": "No text provided"}), 400

    vec_text = vectorizer.transform([email_text])
    prediction = model.predict(vec_text)[0]
    
    # SVM probability is much more calibrated and realistic than Naive Bayes
    confidence = model.predict_proba(vec_text)[0].max()
    
    forensics = extract_forensics(email_text)
    
    return jsonify({
        "is_spam": bool(prediction == 1),
        "confidence": round(confidence * 100, 2),
        "forensics": forensics,
        "original_text": email_text
    })

@app.route('/feedback', methods=['POST'])
def feedback():
    data = request.json
    is_correct = data.get('is_correct')
    was_predicted_spam = data.get('predicted_spam')
    email_text = data.get('text')
    
    if was_predicted_spam:
        actual_label = 'spam' if is_correct else 'ham'
    else:
        actual_label = 'ham' if is_correct else 'spam'
        
    feedback_file = 'feedback_data.csv'
    file_exists = os.path.isfile(feedback_file)
    clean_text = email_text.replace('\n', ' ').replace('\r', '').replace('"', '""')
    
    with open(feedback_file, 'a', encoding='utf-8') as f:
        if not file_exists:
            f.write("Category,Message\n")
        f.write(f'"{actual_label}","{clean_text}"\n')
        
    print(f"Feedback saved: Corrected to {actual_label.upper()}")
    
    # Retrain the SVM with the new data
    train_model()
    
    return jsonify({"status": "success"})

if __name__ == '__main__':
    # Runs locally on port 5000
    app.run(port=5000, debug=True)