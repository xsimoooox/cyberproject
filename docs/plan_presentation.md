# Plan de Présentation — Ransomware Behavior Detection
## 10–12 diapositives · Durée recommandée : 20 minutes + 10 min questions

---

## Répartition de la parole (4 membres)

| Membre | Diapositives | Thème |
|--------|-------------|-------|
| **Membre A** | 1, 2, 3 | Introduction, contexte, architecture |
| **Membre B** | 4, 5, 6 | Données, features, modèles |
| **Membre C** | 7, 8, 9 | Évaluation, résultats, alertes |
| **Membre D** | 10, 11, 12 | Dashboard (démo), limites, conclusion |

---

## Diapositives

### Diapositive 1 — Titre et accroche (Membre A)
**Message principal :** "Peut-on détecter un ransomware avant qu'il termine son travail ?"

**Contenu :**
- Titre du projet
- Noms des membres
- Encadrant / module
- Une image conceptuelle : icône verrou + graphique d'activité fichier

**Accroche orale :** *"Imaginez un processus qui renomme 200 fichiers en 30 secondes
en changeant leur extension. Comment le détecter avant que les dommages soient irréversibles ?"*

---

### Diapositive 2 — Contexte et menace ransomware (Membre A)
**Message principal :** Les ransomwares ont une signature comportementale identifiable.

**Contenu :**
- Définition simple : chiffrement + demande de rançon
- 3 indicateurs comportementaux : volume d'écritures, renommages, diversité de fichiers
- Limite des antivirus à signature (variantes polymorphes)
- Notre approche : analyser le **comportement**, pas le code

**À NE PAS DIRE :** chiffres d'incidents réels sans source vérifiée

---

### Diapositive 3 — Architecture du système (Membre A)
**Message principal :** Un pipeline de bout en bout, entièrement en lecture seule.

**Contenu :**
- Schéma simplifié : Générateur → Prétraitement → Features → Modèles → Alertes → Dashboard
- Mettre en évidence : "Lecture seule — aucune action automatique"
- Mentionner le bandeau "Données synthétiques" visible dans le dashboard

**Démo :** Montrer l'arborescence du dépôt rapidement

---

### Diapositive 4 — Données synthétiques (Membre B)
**Message principal :** 40 scénarios, 4 types d'activité, reproduction garantie.

**Contenu :**
- Tableau des 4 types (normal, batch_legit, ambiguous, ransomware_like)
- Pourquoi synthétique ? → Éthique, reproductibilité, pas de données privées
- Schéma d'un événement (colonnes clés)
- Graine fixe = résultats reproductibles (seed=42)

**Point pédagogique :** *"Sur de vraies données Sysmon, les résultats seraient différents.
C'est une limite que nous assumons explicitement."*

---

### Diapositive 5 — Feature Engineering (Membre B)
**Message principal :** 7 indicateurs comportementaux calculés sur des fenêtres de 10 s.

**Contenu :**
- Tableau des 7 features avec interprétation défensive
- Explication du fenêtrage temporel (sliding window 10 s par processus)
- Importance des features RF (graphique en barres horizontales issu des résultats réels)
  - write_rate : 20.4 %
  - write_count : 18.7 %
  - ext_change_ratio : 16.0 %
- Principe de l'absence de fuite : scalers ajustés sur le train uniquement

---

### Diapositive 6 — Modèles (Membre B)
**Message principal :** Deux approches complémentaires — non supervisée vs supervisée.

**Contenu :**

| | Isolation Forest | Random Forest |
|--|--|--|
| Type | Non supervisé | Supervisé |
| Labels requis | Non | Oui |
| Principe | Isole les points rares | Arbres de décision étiquetés |
| Avantage | Fonctionne sans labels | Précis si données suffisantes |

- Calibration du seuil sur validation (jamais sur test)
- Seuils réels obtenus : IF=0.514, RF=0.990

---

### Diapositive 7 — Résultats réels — Isolation Forest (Membre C)
**Message principal :** 72 % de détection, 0 faux positif — sur données synthétiques.

**Contenu :**
- Matrice de confusion (44 VN · 0 FP · 7 FN · 18 VP)
- Métriques : Précision=1.00 · Rappel=0.72 · F1=0.84
- Détection dès la 1ʳᵉ fenêtre (délai = 0 s borné par la fenêtre de 10 s)
- Les 7 FN : scénarios discrets (chiffrement lent, peu de fichiers)

**Honnêteté :** *"Ces chiffres sont sur un jeu de test de 69 fenêtres.
Les intervalles de confiance sont larges."*

---

### Diapositive 8 — Résultats réels — Random Forest (Membre C)
**Message principal :** Le RF souffre du déséquilibre — leçon ML importante.

**Contenu :**
- Matrice de confusion (44 VN · 0 FP · 21 FN · 4 VP)
- Rappel=0.16 · F1=0.28 — très inférieur à l'IF
- Explication du seuil élevé (0.99) : peu de scénarios malveillants en train
- class_weight='balanced' : compense partiellement
- Comparaison côte à côte IF vs RF (tableau)

---

### Diapositive 9 — Moteur d'alertes explicables (Membre C)
**Message principal :** Chaque alerte est justifiée par des features réelles, jamais inventées.

**Contenu :**
- 3 niveaux : normal · à investiguer · anormal
- 6 règles heuristiques (write_count, ext_change_ratio, files_modified…)
- Structure d'une alerte : process, score, raisons, preuves, recommandation
- Exemple d'alerte anormale avec ses raisons affichées

**Insister :** *"Aucune raison n'apparaît si le seuil n'est pas dépassé."*

---

### Diapositive 10 — Démonstration Dashboard (Membre D)
**Message principal :** Tout est visible et interactif — de la génération aux alertes.

**Démo en direct (5 min) :**
1. Section 1 (Overview) : KPIs, donut des sévérités
2. Section 3 (Activité suspecte) : ouvrir une alerte anormale, lire les raisons
3. Section 4 (Chronologie) : scatter temporel des scores
4. Section 7 (Gestion) : montrer la régénération des données

**En cas de problème technique :** avoir des captures d'écran en secours

---

### Diapositive 11 — Limites et perspectives (Membre D)
**Message principal :** Nous connaissons nos limites — c'est une force.

**Limites honnêtes :**
- Données 100 % synthétiques
- Jeu de test de 69 fenêtres (intervalles de confiance larges)
- Fenêtre fixe de 10 s (arbitraire)
- Pas de contexte réseau, pas de corrélation multi-processus

**Perspectives (non implémentées) :**
- Intégration Sysmon (environnement de labo autorisé)
- Jeux de données publics (CICMALDROID, UMASS)
- Fenêtres adaptatives / modèles temporels (LSTM)
- Export SIEM (STIX/TAXII)

---

### Diapositive 12 — Conclusion (Membre D)
**Message principal :** Un prototype fonctionnel, honnête, reproductible.

**Contenu :**
- Rappel des livrables : 5 étapes · 69 tests · 5 modules · 1 dashboard
- Résultat clé : IF F1=0.84 sur données synthétiques
- Principe central respecté : lecture seule, alertes explicables, aucune preuve fabriquée
- Commande de lancement : `streamlit run app.py`

**Phrase de clôture :** *"Ce prototype montre qu'une approche comportementale légère
peut détecter des patterns suspects tôt. La prochaine étape serait de le valider
sur de vraies données, dans un environnement autorisé."*

---

## Questions probables de l'enseignant et réponses honnêtes

### Q1 — "Pourquoi des données synthétiques ? Ce n'est pas réaliste."

**Réponse :** *"Nous avons fait ce choix délibérément pour trois raisons :
éthique (pas de vraies traces de machines), légale (pas besoin d'autorisation),
et pédagogique (contrôle total des scénarios pour tester des comportements précis).
Nous le signalons clairement dans le README, le dashboard et le rapport.
La prochaine étape serait Sysmon dans un labo autorisé."*

---

### Q2 — "Votre Random Forest a un rappel de 16 %. C'est un échec ?"

**Réponse :** *"C'est un résultat honnête qui reflète une réalité ML importante :
le déséquilibre de classes. Avec ~85 % de fenêtres normales en train,
le RF apprend que 'prédire normal' est presque toujours correct.
class_weight='balanced' atténue le problème mais ne le résout pas avec
si peu de scénarios malveillants. Sur un jeu plus équilibré, le RF serait compétitif."*

---

### Q3 — "Comment calibrez-vous le seuil sans tricher ?"

**Réponse :** *"Nous utilisons strictement le jeu de validation pour la calibration.
Le jeu de test n'est jamais vu avant l'évaluation finale. Le seuil est figé
après la calibration, et le test est évalué une seule fois. C'est le protocole
standard pour éviter le 'peeking'."*

---

### Q4 — "Vos 0 faux positifs sont-ils réalistes ?"

**Réponse :** *"Probablement pas sur de vraies données. Sur notre jeu synthétique,
les scénarios batch_legit et ambiguous ont des signatures qui ne dépassent pas
les seuils. En production, des sauvegardes massives ou des antivirus pourraient
déclencher des faux positifs. C'est une limite explicite de notre évaluation."*

---

### Q5 — "Pourquoi une fenêtre de 10 secondes ?"

**Réponse :** *"C'est un choix paramétrique basé sur la littérature comportementale
(Continella et al., 2016). Une fenêtre courte détecte rapidement ; une fenêtre longue
accumule plus de signal. 10 s est un compromis. Dans les perspectives, nous mentionnons
les fenêtres adaptatives comme amélioration."*

---

### Q6 — "Votre moteur d'alertes fabrique-t-il des raisons ?"

**Réponse :** *"Non. Chaque raison n'apparaît que si la feature observée dépasse
réellement son seuil documenté. Le code de `_check_rules()` est explicite sur ce point.
Nous avons même un test unitaire `test_reasons_only_for_exceeded_features` qui
vérifie cette propriété."*

---

### Q7 — "Qu'est-ce que l'Isolation Forest exactement ?"

**Réponse :** *"C'est un algorithme qui construit des arbres binaires aléatoires
sur les données. Un point est 'isolé' rapidement s'il est rare ou éloigné de la masse —
il faut peu de coupures pour l'atteindre. Le score d'anomalie est inversement
proportionnel au nombre moyen de coupures. C'est non supervisé : il n'a pas besoin
de labels pour s'entraîner."*

---

### Q8 — "Pourquoi combiner IF et RF dans le moteur d'alertes ?"

**Réponse :** *"Chaque modèle a ses forces. L'IF détecte les anomalies volumétriques
sans labels ; le RF utilise les labels pour affiner. La combinaison pondérée (40% IF,
60% RF) permet de bénéficier des deux approches. En pratique, si un seul modèle
est disponible, le moteur fonctionne avec lui seul."*

---

### Q9 — "Ce système pourrait-il être utilisé en production ?"

**Réponse :** *"Non, pas dans son état actuel. Trois prérequis manquent :
(1) validation sur de vraies données Sysmon dans un environnement autorisé,
(2) ajustement des seuils sur des données opérationnelles réelles,
(3) supervision continue d'un professionnel de la sécurité.
Le README et le rapport signalent explicitement ces limites."*

---

### Q10 — "Comment avez-vous évité le data leakage ?"

**Réponse :** *"Trois mesures : (1) découpage par scénario entier, pas par fenêtre —
impossible pour un scénario d'être à la fois en train et en test.
(2) Scalers ajustés exclusivement sur le train, appliqués au val et au test.
(3) Calibration du seuil sur le val uniquement, test évalué une seule fois.
Nous avons un test unitaire `test_split_by_scenario_no_leakage` qui vérifie
l'absence de scénarios communs."*
