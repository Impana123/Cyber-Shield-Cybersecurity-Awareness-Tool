from flask import Flask, render_template, request, jsonify
from analyzer import analyze_url, evaluate_password, analyze_email_content

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cyber-shield-awareness-secret-key-2026'

THREAT_TOPICS = [
    {
        "id": "phishing",
        "title": "Phishing & Spear Phishing",
        "icon": "mail",
        "summary": "Deceptive communications masquerading as trustworthy entities to extract credentials or funds.",
        "tips": [
            "Check the sender domain carefully, not just the display name.",
            "Beware of artificial urgency (e.g., 'Account suspended in 24 hours').",
            "Inspect link targets before clicking."
        ]
    },
    {
        "id": "social-engineering",
        "title": "Social Engineering",
        "icon": "users",
        "summary": "Psychological manipulation inducing individuals to break normal security procedures.",
        "tips": [
            "Never share 2FA codes or OTPs over phone or chat.",
            "Verify unexpected requests through a trusted, independent channel.",
            "Be skeptical of unsolicited offers or emotional appeals."
        ]
    },
    {
        "id": "ransomware",
        "title": "Ransomware & Malware",
        "icon": "shield-alert",
        "summary": "Malicious software encrypting files or locking devices until ransom is paid.",
        "tips": [
            "Maintain regular, offline (air-gapped) backups.",
            "Never enable macros on downloaded Office attachments.",
            "Keep OS and browsers updated with the latest security patches."
        ]
    }
]

@app.route('/')
def home():
    return render_template('index.html', topics=THREAT_TOPICS)

@app.route('/analyzer', methods=['GET', 'POST'])
def url_analyzer():
    result = None
    url_input = ""
    if request.method == 'POST':
        url_input = request.form.get('url', '')
        result = analyze_url(url_input)
    return render_template('url_analyzer.html', result=result, url_input=url_input)

@app.route('/password-check', methods=['GET', 'POST'])
def password_check():
    result = None
    pwd_input = ""
    if request.method == 'POST':
        pwd_input = request.form.get('password', '')
        result = evaluate_password(pwd_input)
    return render_template('password_check.html', result=result, pwd_input=pwd_input)

@app.route('/email-analyzer', methods=['GET', 'POST'])
def email_analyzer():
    result = None
    email_input = ""
    if request.method == 'POST':
        email_input = request.form.get('email_content', '')
        result = analyze_email_content(email_input)
    return render_template('email_analyzer.html', result=result, email_input=email_input)

@app.route('/threats')
def threats():
    return render_template('threats.html', topics=THREAT_TOPICS)

@app.route('/quiz')
def quiz():
    return render_template('quiz.html')

@app.route('/api/analyze-url', methods=['POST'])
def api_analyze_url():
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    return jsonify(analyze_url(url))

@app.route('/api/analyze-password', methods=['POST'])
def api_analyze_password():
    data = request.get_json(silent=True) or {}
    password = data.get('password', '')
    return jsonify(evaluate_password(password))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
