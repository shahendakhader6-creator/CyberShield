CYBERSHIELD PRO — ADVANCED COMPUTER SECURITY LEARNING PLATFORM

REQUIREMENTS
- Windows 10/11
- Python 3.10 or newer
- Internet connection for the first dependency installation

INSTALL / RUN
1. Extract the ZIP file to a normal folder (for example Desktop\CyberShield).
2. Open the extracted CyberShield folder.
3. Double-click run.bat.
4. Wait while the launcher creates .venv and installs requirements.
5. Keep the terminal window open while using the application.
6. Open http://127.0.0.1:5001 in your browser if it does not open automatically.
7. Press Ctrl+C in the terminal to stop the local server.

MODULES
- Encryption Lab: Caesar, Monoalphabetic, Row-Column Transposition, Playfair, AES-GCM, Vigenere, One-Time Pad, Hill, RSA-OAEP, Rail Fence and Jefferson disk demonstrations.
- Cipher Visualizer: guided, step-by-step explanations for every supported algorithm, with the actual transformation output; includes Caesar letter-by-letter arithmetic, OTP key generation, and RSA key generation.
- AES Advanced Lab: accurate AES-128 single-block trace with State Matrix, SubBytes, ShiftRows, MixColumns, AddRoundKey, and all 11 expanded round keys.
- File Security: password-derived AES-256-GCM file encryption and authenticated decryption.
- Attack Simulator: educational Caesar brute-force demonstration.
- Password Studio: local password-strength estimate and secure password generation.
- Learn Algorithms: classical cipher guides and worked examples.

SECURITY NOTES
- Classical ciphers are for education only and must not protect real information.
- SHA-256/SHA-512 are hash functions, not encryption.
- AES-GCM is authenticated encryption. Never reuse a nonce with the same AES key.
- RSA-OAEP is for small data / key wrapping, not bulk file encryption.
- RSA-PSS is used for digital signatures; keep private keys secret.
- A hash detects changes only when compared against a trusted reference digest.
- The network module performs passive DNS/IP lookups only. Only investigate systems you own or are authorized to assess.
- This is an educational local application, not a certified security product or formal audit tool.

LATEST REDESIGN ADDITIONS
- Light theme by default, optional dark-mode toggle, and Arabic/English direction toggle.
- Encryption Lab includes algorithm cards, ready examples, copy controls, and step navigation. The Cipher Visualizer now supports guided walkthroughs for all supported algorithms.
- Plaintext, Key, and Ciphertext use consistent semantic colors.
- Learn Algorithms includes classical cipher guides and worked examples.
- AES hexadecimal reference and AES-128 round-by-round visualizer are included.
- CyberShield is fully offline after installation/build. No Gemini API key, AI account, or external AI service is required. The AI assistant and all AI configuration have been removed intentionally.

AUTOMATED AES TRACE TESTS
- After installing requirements, open a terminal in the CyberShield folder.
- Run: python -m unittest discover -s tests -v
- The included tests verify the published AES-128 known-answer vector for both encryption and decryption, plus input validation.

DECEMBER 2026 UPDATE
- Added a visually distinct Phishing & URL Analyzer. It performs local heuristic checks on URL structure and never opens or visits the submitted link. Results are indicative only and are not a guarantee of safety.
- Removed the File Security vault module and its file encrypt/decrypt API endpoints.
- Added SHA-256 and SHA-512 (SHA-2 family) to Learn Algorithms and the Encryption Lab. Hashing produces a one-way digest; it does not encrypt/decrypt and requires no key.
- RSA is included in Learn Algorithms and remains available in the Encryption Lab.
