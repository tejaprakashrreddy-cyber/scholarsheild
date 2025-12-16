from flask import Flask, request, jsonify, render_template_string
import re

app = Flask(__name__)

# --- CONFIGURATION: The "Panic Dictionary" ---
# These are keywords commonly used to scare students/users.
# In a real app, this would be a larger database or an ML model.
PANIC_KEYWORDS = {
    "high": ["immediate", "urgent", "suspended", "warrant", "arrest", "breach", "unauthorized"],
    "medium": ["verify", "update", "limit", "expire", "password", "bank", "ssn", "overdue"]
}

SUSPICIOUS_LINKS = ["bit.ly", "tinyurl", "ngrok", ".xyz", "login-update"]

# --- HTML TEMPLATE (Frontend for Testing) ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>ScholarShield Prototype</title>
    <style>
        body { font-family: sans-serif; max-width: 800px; margin: 40px auto; padding: 20px; }
        .container { border: 1px solid #ccc; padding: 20px; border-radius: 8px; }
        textarea { width: 100%; height: 150px; margin-bottom: 10px; padding: 10px; }
        button { background-color: #007bff; color: white; padding: 10px 20px; border: none; cursor: pointer; }
        button:hover { background-color: #0056b3; }
        #result { margin-top: 20px; padding: 15px; display: none; border-radius: 5px; }
        .safe { background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .suspicious { background-color: #fff3cd; color: #856404; border: 1px solid #ffeeba; }
        .danger { background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
    </style>
</head>
<body>
    <div class="container">
        <h2>🛡️ ScholarShield Detector</h2>
        <p>Paste a suspicious email or text message below to analyze its risk.</p>
        
        <textarea id="emailText" placeholder="Example: URGENT! Your library account is suspended. Click bit.ly/login to pay fine..."></textarea>
        <button onclick="analyzeText()">Analyze Risk</button>

        <div id="result"></div>
    </div>

    <script>
        async function analyzeText() {
            const text = document.getElementById('emailText').value;
            const response = await fetch('/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: text })
            });
            
            const data = await response.json();
            const resultDiv = document.getElementById('result');
            
            // Set Color Class
            resultDiv.className = ''; 
            if (data.risk_level === "High") resultDiv.classList.add('danger');
            else if (data.risk_level === "Medium") resultDiv.classList.add('suspicious');
            else resultDiv.classList.add('safe');

            resultDiv.style.display = 'block';
            resultDiv.innerHTML = `
                <h3>Risk Score: ${data.score}/100 (${data.risk_level})</h3>
                <p><strong>Analysis:</strong></p>
                <ul>${data.explanation.map(item => `<li>${item}</li>`).join('')}</ul>
            `;
        }
    </script>
</body>
</html>
"""

# --- BACKEND LOGIC ---

def calculate_risk(text):
    score = 0
    explanation = []
    text_lower = text.lower()

    # 1. Check for Panic Keywords (High Risk)
    for word in PANIC_KEYWORDS["high"]:
        if word in text_lower:
            score += 30
            explanation.append(f"Contains high-pressure word: '{word}'")

    # 2. Check for Moderate Keywords (Medium Risk)
    for word in PANIC_KEYWORDS["medium"]:
        if word in text_lower:
            score += 15
            explanation.append(f"Asking for sensitive action: '{word}'")

    # 3. Check for Suspicious Link Patterns
    # (In a real app, we would scan actual href tags)
    for link in SUSPICIOUS_LINKS:
        if link in text_lower:
            score += 25
            explanation.append(f"Contains suspicious link domain: '{link}'")

    # 4. Check for 'Shouting' (All Caps)
    # If more than 20% of the text is uppercase (and text is long enough)
    if len(text) > 20:
        caps_ratio = sum(1 for c in text if c.isupper()) / len(text)
        if caps_ratio > 0.2:
            score += 15
            explanation.append("Excessive use of CAPITAL LETTERS (Sign of aggression/urgency)")

    # 5. Cap the score at 100
    score = min(score, 100)

    # Determine Level
    if score > 60:
        level = "High"
    elif score > 20:
        level = "Medium"
    else:
        level = "Low"
        explanation.append("No obvious threats detected.")

    return score, level, explanation

# --- ROUTES ---

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    text = data.get('text', '')
    
    if not text:
        return jsonify({"error": "No text provided"}), 400

    score, level, explanation = calculate_risk(text)

    return jsonify({
        "score": score,
        "risk_level": level,
        "explanation": explanation
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)

from flask import Flask, request, jsonify, render_template
from logic import PhishingScorer  # Importing your logic class

app = Flask(__name__)
scorer = PhishingScorer() # Initialize the engine once

@app.route('/')
def home():
    # This looks for index.html inside the 'templates' folder
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    text = data.get('text', '')

    if not text:
        return jsonify({"error": "No text provided"}), 400

    # Use the logic class to analyze
    result = scorer.analyze(text)

    # Map the logic result to the JSON format the frontend expects
    return jsonify({
        "score": result['score'],
        "risk_level": result['risk_label'],
        "explanation": result['details']
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)