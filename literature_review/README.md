# Literature review

Work on phishing, injection and malicious-file detection mostly covers one input type at a time. SentinelFlow combines links, files and data in one explainable pipeline with human review of disputed verdicts.

## Comparison
| Study | Method | Key result | Gap for our use |
|---|---|---|---|
| Chen et al., 2025 | Content matching + deep CNN | 98.35% accuracy | SQLi/XSS only |
| Li et al. (PhishDebate), 2025 | Multi-agent LLM debate | 98.2% recall | Phishing websites only |
| Li et al., 2024 | Review of phishing detection | Survey | Not a working system |
| Bakir (UniEmbed), 2025 | Feature fusion + ML | XSS/SQLi detection | No file or URL checks |
| Hossain et al., 2024 | Explainable ML on PDF features | Interpretable detection | PDF files only |
| Srinivas et al., 2025 | Survey of LLMs and agents in SOC | Survey | Not a working system |

## Papers
1. W. Li, S. Manickam, Y.-W. Chong, W. Leng, and P. Nanda, “A state-of-the-art review on phishing website detection techniques,” IEEE Access, vol. 12, pp. 187976–188012, 2024. [Search](https://scholar.google.com/scholar?q=A+state-of-the-art+review+on+phishing+website+detection+techniques)
2. K. Lim, J. Park, and D. Kim, “Phishing vs. legit: Comparative analysis of client-side resources of phishing and target brand websites,” in Proc. ACM Web Conf. (WWW), 2024, pp. 1756–1767. [Search](https://scholar.google.com/scholar?q=Phishing+vs.+legit%3A+Comparative+analysis+of+client-side+resources+of+phishing+and+target+brand+websites)
3. S. Gallagher, B. Gelman, S. Taoufiq, T. Vörös, Y. Lee, A. Kyadige, and S. Bergeron, “Phishing and social engineering in the age of LLMs,” Springer Nature Switzerland, 2024, pp. 81–86. [Search](https://scholar.google.com/scholar?q=Phishing+and+social+engineering+in+the+age+of+LLMs)
4. T. Koide, H. Nakano, and D. Chiba, “ChatPhishDetector: Detecting phishing sites using large language models,” IEEE Access, vol. 12, pp. 154381–154400, 2024. [Search](https://scholar.google.com/scholar?q=ChatPhishDetector%3A+Detecting+phishing+sites+using+large+language+models)
5. J. Lee, P. Lim, B. Hooi, and D. M. Divakaran, “Multimodal large language models for phishing webpage detection and identification,” in Proc. APWG Symp. Electronic Crime Research (eCrime), 2024. [Search](https://scholar.google.com/scholar?q=Multimodal+large+language+models+for+phishing+webpage+detection+and+identification)
6. Y. Li, C. Huang, S. Deng, M. L. Lock, T. Cao, N. Oo, H. W. Lim, and B. Hooi, “KnowPhish: Large language models meet multimodal knowledge graphs for enhancing reference-based phishing detection,” in Proc. 33rd USENIX Security Symp., 2024, pp. 793–810. [Search](https://scholar.google.com/scholar?q=KnowPhish%3A+Large+language+models+meet+multimodal+knowledge+graphs+for+enhancing+reference-based+phishing+detection)
7. T. Cao, C. Huang, Y. Li, H. Wang, A. He, N. Oo, and B. Hooi, “PhishAgent: A robust multimodal agent for phishing webpage detection,” in Proc. AAAI Conf. Artificial Intelligence, 2025. arXiv:2408.10738. [Paper](https://arxiv.org/abs/2408.10738)
8. W. Li, S. Manickam, Y.-W. Chong, and S. Karuppayah, “PhishDebate: An LLM-based multi-agent framework for phishing website detection,” arXiv:2506.15656, 2025. [Paper](https://arxiv.org/abs/2506.15656)
9. Y. Xue, E. Spero, Y. S. Koh, and G. Russello, “MultiPhishGuard: An LLM-based multi-agent system for phishing email detection,” arXiv:2505.23803, 2025. [Paper](https://arxiv.org/abs/2505.23803)
10. N. T. Vy Nguyen, F. D. Childress, and Y. Yin, “Debate-driven multi-agent LLMs for phishing email detection,” in Proc. 13th Int. Symp. Digital Forensics and Security (ISDFS), 2025, pp. 1–5. [Search](https://scholar.google.com/scholar?q=Debate-driven+multi-agent+LLMs+for+phishing+email+detection)
11. T. Guo, X. Chen, Y. Wang, R. Chang, S. Pei, N. V. Chawla, O. Wiest, and X. Zhang, “Large language model based multi-agents: A survey of progress and challenges,” arXiv:2402.01680, 2024. [Paper](https://arxiv.org/abs/2402.01680)
12. T. Liang, Z. He, W. Jiao, X. Wang, Y. Wang, R. Wang, Y. Yang, S. Shi, and Z. Tu, “Encouraging divergent thinking in large language models through multi-agent debate,” in Proc. EMNLP, 2024, pp. 17889–17904. [Search](https://scholar.google.com/scholar?q=Encouraging+divergent+thinking+in+large+language+models+through+multi-agent+debate)
13. R. Huang, “Improving spam detection with a multi-agent debate framework,” in Proc. IEEE 4th ICIBA, vol. 4, 2024, pp. 1345–1349. [Search](https://scholar.google.com/scholar?q=Improving+spam+detection+with+a+multi-agent+debate+framework)
14. S. Baskota, “Phishing URL detection using Bi-LSTM,” arXiv:2504.21049, 2025. [Paper](https://arxiv.org/abs/2504.21049)
15. C.-M. Rosca, A. Stancu, and C. Popescu, “Machine learning models for SQL injection detection,” Electronics, vol. 14, no. 17, p. 3420, 2025. [Search](https://scholar.google.com/scholar?q=Machine+learning+models+for+SQL+injection+detection)
16. Y. Chen, G. Liang, and Q. Wang, “Research on SQL injection detection technology based on content matching and deep learning,” Computers, Materials & Continua, vol. 84, no. 1, pp. 1145–1167, 2025. [Paper](https://doi.org/10.32604/cmc.2025.063319)
17. R. Bakır, “UniEmbed: A novel approach to detect XSS and SQL injection attacks leveraging multiple feature fusion with machine learning techniques,” Arabian J. Sci. Eng., vol. 50, pp. 15591–15604, 2025. [Search](https://scholar.google.com/scholar?q=UniEmbed%3A+A+novel+approach+to+detect+XSS+and+SQL+injection+attacks+leveraging+multiple+feature+fusion+with+machine+learning+techniques)
18. G. M. S. Hossain, K. Deb, H. Janicke, and I. H. Sarker, “PDF malware detection: Toward machine learning modeling with explainability analysis,” IEEE Access, vol. 12, pp. 13833–13859, 2024. [Paper](https://doi.org/10.1109/ACCESS.2024.3357620)
19. Z. Li, H. Zhu, H. Liu, J. Song, and Q. Cheng, “Comprehensive evaluation of Mal-API-2019 dataset by machine learning in malware detection,” Int. J. Comput. Sci. Inf. Technol., vol. 2, no. 1, 2024. [Search](https://scholar.google.com/scholar?q=Comprehensive+evaluation+of+Mal-API-2019+dataset+by+machine+learning+in+malware+detection)
20. A. Shaji, G. Krishna, C. B. Harigovind, S. Gopika, S. Remya, and S. Ramasubbareddy, “Machine learning-based detection of malicious PDF files: A comparative analysis,” in Intelligent Computing and Communication (ICICC 2025), Springer, 2026, pp. 65–73. [Search](https://scholar.google.com/scholar?q=Machine+learning-based+detection+of+malicious+PDF+files%3A+A+comparative+analysis)
21. A. Habibzadeh, F. Feyzi, and R. E. Atani, “Large language models for security operations centers: A comprehensive survey,” arXiv:2509.10858, 2025. [Paper](https://arxiv.org/abs/2509.10858)
22. S. Srinivas, B. Kirk, J. Zendejas, M. Espino, M. Boskovich, A. Bari, K. Dajani, and N. Alzahrani, “AI-augmented SOC: A survey of LLMs and agents for security automation,” J. Cybersecur. Priv., vol. 5, no. 4, p. 95, 2025. [Search](https://scholar.google.com/scholar?q=AI-augmented+SOC%3A+A+survey+of+LLMs+and+agents+for+security+automation)
