const quizData = [
    {
        question: "You receive an email from your bank stating 'URGENT: Your account will be locked in 24 hours. Click here to verify your credentials.' What should you do?",
        options: [
            "Click the link immediately and update your details.",
            "Ignore the link and log into your bank by typing the official URL directly into your browser.",
            "Forward the email to all your friends as a warning."
        ],
        correct: 1
    },
    {
        question: "Which of the following URL structures presents the highest risk of phishing/spoofing?",
        options: [
            "https://github.com/login",
            "https://login.paypal.com.account-update.xyz/signin",
            "https://www.microsoft.com/en-us/"
        ],
        correct: 1
    },
    {
        question: "What is a primary characteristic of a strong password?",
        options: [
            "Your pet's name followed by your birth year.",
            "A short 6-character sequence of numbers.",
            "Long length (12+ characters) combining uppercase, lowercase, numbers, and symbols."
        ],
        correct: 2
    }
];

let currentQuestion = 0;
let score = 0;

function loadQuiz() {
    const qBox = document.getElementById('question-text');
    const optList = document.getElementById('options-list');
    const prog = document.getElementById('question-progress');

    if (currentQuestion >= quizData.length) {
        document.getElementById('question-box').classList.add('hidden');
        document.getElementById('result-box').classList.remove('hidden');
        document.getElementById('score-display').innerText = `You scored ${score} out of ${quizData.length}!`;
        return;
    }

    const current = quizData[currentQuestion];
    prog.innerText = `Question ${currentQuestion + 1} of ${quizData.length}`;
    qBox.innerText = current.question;
    optList.innerHTML = '';

    current.options.forEach((opt, idx) => {
        const btn = document.createElement('button');
        btn.className = "w-full text-left p-3 rounded-lg border hover:bg-blue-50 hover:border-blue-300 transition text-sm font-medium text-slate-700";
        btn.innerText = opt;
        btn.onclick = () => selectOption(idx, current.correct);
        optList.appendChild(btn);
    });
}

function selectOption(selected, correct) {
    if (selected === correct) {
        score++;
    }
    currentQuestion++;
    loadQuiz();
}

function restartQuiz() {
    currentQuestion = 0;
    score = 0;
    document.getElementById('result-box').classList.add('hidden');
    document.getElementById('question-box').classList.remove('hidden');
    loadQuiz();
}

document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('quiz-container')) {
        loadQuiz();
    }
});
