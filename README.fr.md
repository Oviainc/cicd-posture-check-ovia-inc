# CI/CD Posture Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur de posture de compromission CI/CD, construit par OVIA : un vérificateur de posture local et hors ligne pour une organisation GitHub et la configuration CI qui l'entoure, travaillant à partir d'un inventaire que l'opérateur exporte et fournit, couvrant les membres, les jetons, les dépôts et la configuration des flux de travail. Rien de ce qui est fourni au vérificateur ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Quand un pipeline CI est compromis, le rayon d'explosion est l'organisation entière : chaque dépôt que les jetons peuvent toucher, chaque flux de travail qui s'exécute sur la confiance. Les questions de posture méritent des réponses avant qu'un incident les pose, et les réponses se trouvent dans une configuration que l'opérateur possède déjà. Ce vérificateur lit cet inventaire exporté localement et note la posture, sans accès réseau et sans justificatifs manipulés.

# Vérificateur de posture de compromission CI/CD

Un vérificateur de posture local et hors ligne pour une organisation GitHub
et la configuration CI autour de l'organisation. Python 3, bibliothèque
standard uniquement, aucun accès réseau. Rien de ce qui est fourni au
vérificateur ne quitte la machine.

**L'inventaire est exporté par l'opérateur et fourni par l'opérateur.** Un
opérateur exporte ou assemble un inventaire JSON de sa propre organisation :
membres, jetons, dépôts, valeurs par défaut des flux de travail,
environnements, secrets, et remet le fichier au vérificateur. Le vérificateur
ne vérifie rien en direct : aucun appel à l'API GitHub, aucun sondage en
direct, aucune utilisation de justificatifs. Chaque verdict décrit
l'inventaire fourni, exactement tel que fourni, et rien au-delà de
l'inventaire fourni.

## Le cas que le vérificateur encode

Résumé du cas, selon la divulgation propre à 1Password de l'incident de
novembre 2026 (enquête ouverte le 19 novembre 2026 ; revérifier la
divulgation elle-même pour les mises à jour, les corrections et toute
constatation ultérieure) : le compte GitHub d'entreprise d'un employé a été
compromis. Ce seul compte a atteint le code source, a permis de pousser du
code malveillant vers des services dorsaux, a ouvert l'accès CI/CD, et a
téléchargé un sous-ensemble de métadonnées administratives de clients. Le
contenu des coffres n'a jamais été accessible : par conception, le produit a
tenu. Le pipeline autour du produit n'a pas tenu.

La leçon que le vérificateur encode : une compromission cesse d'être un
événement à un compte quand un compte détient un accès permanent, des droits
de poussée vers les chemins de production, des jetons larges et des secrets
CI à portée de main. Chaque vérification ci-dessous correspond à une étape de
ce chemin.

## Utilisation

```bash
python3 cicd_posture_check.py --inventory path/to/inventory.json
python3 cicd_posture_check.py path/to/inventory.json
python3 cicd_posture_check.py --inventory path/to/inventory.json --json
```

Des exemples commentés sont livrés dans `samples/` :

```bash
python3 cicd_posture_check.py --inventory samples/weak-posture-org.json
python3 cicd_posture_check.py --inventory samples/hardened-org.json
```

Codes de sortie : `1` quand une constatation critique existe, `0` sinon, `2`
en cas d'erreur d'utilisation ou d'entrée. Avec `--json`, le rapport
s'imprime en JSON analysable avec les résultats par vérification, les comptes
de constatations, le score et le verdict.

Exemple de sortie, exemple à posture faible (rogné) :

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

## Schéma d'inventaire

Le niveau supérieur est un seul objet JSON. Un champ absent de l'inventaire
est traité comme **inconnu** et signalé honnêtement, jamais passé sous
silence, parce qu'une lacune d'exportation n'est pas une preuve d'un
contrôle.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Notes sur les champs :

- `members[].role` : `owner`, `admin` ou `member`.
- `tokens[].type` : `classic PAT`, `fine-grained PAT`, `deploy key` ou
  `app token`. Un `tokens[].repo` facultatif nomme le dépôt auquel une clé de
  déploiement appartient.
- `repos[].production` : marqueur facultatif pour un dépôt de version / de
  production. Quand le marqueur est absent, un dépôt portant un
  environnement nommé `production` compte comme un dépôt de production.
- `repos[].actions_policy` : `all`, `selected` ou `local only`.
- `third_party_actions[].pinned_to` : `sha`, `tag` ou `branch`.
- `public_repo` peut être omis quand `visibility` énonce `public` ou
  `private` ; le vérificateur lit l'un ou l'autre champ.

## Les huit vérifications, appariées au chemin de l'incident

1. **Rayon d'explosion à un compte** : l'étape du compte compromis. Signale
   les propriétaires/administrateurs sans authentification à deux facteurs,
   la 2FA non exigée à l'échelle de l'organisation, et le SSO non appliqué.
   La gravité monte à critique quand les faiblesses se combinent : SSO
   désactivé avec aucune exigence de 2FA à l'échelle de l'organisation, ou un
   compte privilégié sans 2FA sous une organisation qui n'exige pas la 2FA.
2. **Accès périmé** : un accès permanent que personne ne surveille. Les
   membres et collaborateurs externes inactifs au-delà de 90 jours sont
   signalés élevés ; les propriétaires/administrateurs inactifs au-delà de 90
   jours sont signalés critiques.
3. **Jetons trop larges** : les clés qu'un compte compromis laisse derrière.
   Les PAT classiques portant des portées `repo` ou `admin` sont signalés
   élevés ; les jetons sans expiration sont signalés élevés ; les clés de
   déploiement avec accès en écriture sont signalées élevées ; les jetons de
   plus de 180 jours sont signalés moyens.
4. **Chemins de version non protégés** : l'étape de la poussée. Une branche
   par défaut non protégée, zéro revue requise, CODEOWNERS non appliqué, et
   des commits non signés permis sont chacun signalés élevés ; une branche
   non protégée combinée à zéro revue requise est signalée critique.
5. **Valeurs par défaut des permissions CI** : la porte CI/CD ouverte. Les
   permissions par défaut du jeton de flux de travail réglées à `write` sont
   signalées élevées ; une politique d'actions à `all` est signalée moyenne.
6. **Actions tierces non épinglées** : du code tiers à l'intérieur du
   pipeline. Les actions épinglées à une étiquette ou à une branche plutôt
   qu'à un SHA de commit complet sont signalées moyennes, et élevées sur les
   dépôts de production.
7. **Exécuteurs auto-hébergés sur des dépôts publics** : du code de demandes
   de tirage de forks s'exécutant sur les machines propres à l'opérateur est
   signalé critique.
8. **Barrières d'environnement et rotation des secrets** : des secrets CI à
   portée de main. Un environnement de production tenant des secrets sans
   réviseurs requis est signalé élevé ; un secret non tourné au-delà de 365
   jours est signalé moyen.

## Verdicts et score

Le rapport note les vérifications réussies sur huit, liste chaque
constatation avec la preuve d'inventaire derrière la constatation, et se
ferme sur l'un de deux verdicts :

- **POSTURE HOLDS ON SUPPLIED INVENTORY** : aucune constatation critique ni
  élevée. Les constatations moyennes et inconnues s'impriment quand même et
  comptent quand même contre le score.
- **FINDINGS TO CLOSE** : au moins une constatation critique ou élevée,
  listée au complet.

La réserve s'imprime avec chaque rapport : le verdict ne couvre que
l'inventaire fourni, et la session active d'un compte compromis n'est pas
visible pour un balayage de posture.

## Limites documentées

- **Données fournies uniquement.** Le vérificateur lit un seul fichier JSON.
  Des données d'exportation erronées ou périmées produisent un verdict erroné
  ou périmé, et tout ce que l'exportation a laissé de côté reste non examiné.
- **Posture, pas détection.** Le vérificateur ne peut pas voir une session
  active, un jeton en direct en usage, une poussée déjà faite, ni aucun
  comportement à l'exécution. Un verdict qui tient n'est pas une preuve
  qu'aucune compromission n'est en cours.
- **Forme GitHub.** Le schéma modélise les organisations GitHub et GitHub
  Actions. Les autres forges et systèmes CI ont besoin d'un inventaire
  traduit dans le schéma, et les choix de traduction appartiennent à
  l'opérateur.
- **Les seuils sont énoncés, pas cachés.** 90 jours pour l'accès périmé, 180
  jours pour l'âge des jetons, 365 jours pour la rotation des secrets. Les
  opérateurs qui appliquent des seuils plus serrés devraient lire les
  constatations moyennes comme des invites, pas comme des réussites.
- **Marquage de production.** Les vérifications qui pondèrent les dépôts de
  production reposent sur le marqueur `production` ou un nom d'environnement
  `production` dans l'inventaire. Un dépôt de production non marqué est noté
  comme un dépôt ordinaire aux vérifications où la gravité dépend de la
  marque.
- **Jugement de motifs, pas preuve.** Un signalement énonce que l'inventaire
  fourni correspond à une étape du chemin de compromission divulgué. Fermer
  une constatation prend quand même une décision humaine sur le système en
  direct, suivie d'une exportation fraîche et d'une nouvelle exécution.

## Ordre de correction

Fermer d'abord les constatations critiques : comptes privilégiés sans 2FA
sous une politique d'organisation faible, propriétaires périmés, branches non
protégées avec zéro revue requise, et exécuteurs auto-hébergés sur des dépôts
publics. Puis les constatations élevées : jetons larges et sans expiration,
valeurs par défaut d'écriture en CI, environnements de production sans
réviseurs. Épingler chaque action tierce à un SHA de commit complet, faire
tourner les secrets au-delà de la marque d'un an, et retirer l'accès des
comptes inactifs au-delà de 90 jours, ou consigner une exception nommée avec
une date de revue.

## Tests

Les tests unitaires hors ligne couvrent chaque vérification, la règle
d'honnêteté des champs manquants, le calcul du score, les deux exemples, les
codes de sortie de l'interface en ligne de commande, la sortie JSON, et un
test de garde affirmant que le code source du vérificateur ne porte aucun
module réseau ou de génération de processus :

```bash
python3 -m unittest test_cicd_posture_check -v
```

## Sources

- Divulgation publique propre à 1Password de l'incident de novembre 2026
  (enquête ouverte le 19 novembre 2026) : le résumé du cas ci-dessus suit la
  divulgation ; revérifier la divulgation pour les mises à jour avant de se
  fier à un détail.

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
