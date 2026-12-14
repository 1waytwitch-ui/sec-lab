# SEC LAB 1.0.0 · guide de la Release Candidate

## Avant le lancement

Cette version x64 est non signée. Comparer les empreintes avec une référence obtenue séparément auprès du producteur. Si la provenance ou l’intégrité sont incertaines, ne pas lancer. Ne pas désactiver les protections de Windows. Utiliser un compte standard, un répertoire local sans lien ni jonction, avec des droits d’écriture limités. Cible de développement Windows 11 x64 avec Windows PowerShell 5.1 et .NET Framework 4.8. Compatibilité à confirmer sur chaque environnement.

Extraire toute l’archive, puis ouvrir SEC-LAB.exe. Aucun démarrage automatique, aucune élévation. Les données restent dans LocalAppData, dossier SEC LAB 3. Les référentiels publics résident dans SEC LAB Catalogs 1. L’option --portable isole les données et le cache dans SEC-LAB-Data à côté du programme après confirmation. DPAPI dépend du profil Windows. Un transfert ne garantit pas la relecture. Conserver les données séparément et ne partager que l’archive d’origine.

## Lire un relevé

Lancer un audit. Le tableau de bord montre le dernier relevé lisible et son heure. Un rapport consulté dans l’historique reste affiché jusqu’à un nouvel audit ou une autre sélection. Les modules regroupent des preuves déroulantes. La recherche du tableau de bord porte sur tous les modules. Les lignes sont classées par gravité. Une donnée inaccessible ou historique ne vaut pas conformité. Les risques signalent des points à vérifier.

Dans Vulnérabilités, actualiser les référentiels si souhaité puis relancer l’audit. Les adresses publiques sont fixes, les requêtes ne contiennent aucun inventaire. Les services distants voient les métadonnées réseau usuelles. Une première exécution sans cache peut réduire la couverture. Les entrées couvertes possèdent au moins une règle vérifiée, parfois historique. Les catalogues ne constituent pas une analyse exhaustive. L’absence de correspondance ne garantit rien. Vérifier la fraîcheur, les conditions d’application et les bulletins éditeurs avant de décider.

Le monitoring est volontaire et limité à la session. Un premier audit complet est suivi d’un intervalle de 15 minutes après chaque fin de mesure. Le changement d’une empreinte est un indice. Les processus brefs ou protégés peuvent échapper au suivi. Une fermeture interrompt la surveillance. Les relevés s’accumulent, surveiller l’espace disponible.

Dans Remédiation, simuler une ou plusieurs corrections et enregistrer une décision. Une intervention déclarée reste à vérifier par un audit comparatif. SEC LAB n’applique aucune correction. Dans Rapports, sélectionner un instantané UTC pour le consulter ou le comparer au relevé affiché. Les heures de relevé sont locales. Pour les archives compatibles 2.2 et 2.3, choisir le fichier .slab avec son HTML voisin ou un .choices. La synthèse importée est historique et ne change pas les décisions actives. Conserver les originaux.

Les exports HTML et JSON complets sont en clair. Le partage propose uniquement des compteurs avec aperçu avant écriture. Aucun envoi automatique. Les empreintes techniques pseudonymisées et les états de configuration des rapports complets restent confidentiels.

## Installation et retour

L’installateur facultatif SEC-LAB-Setup-1.0.0.exe demande confirmation et copie SEC-LAB.exe et le fichier [LICENSE](LICENSE) de la licence MIT dans LocalAppData, sous Programs puis SEC LAB puis 1.0.0. Aucun raccourci ni modification du registre. Ouvrir le programme depuis ce dossier. Le même installateur avec --remove demande confirmation et retire le binaire identique et la licence si elle est inchangée. Un fichier préexistant bloque l’installation. Ne jamais écraser une installation antérieure. Les données et les autres versions restent en place. Ne jamais exécuter le programme en administrateur.

Les mises à jour sont bloquées sans certificat approuvé. Pour une nouvelle livraison, conserver l’ancienne version et une copie des données, vérifier origine, signature quand disponible et empreintes hors bande, puis tester séparément sans écraser le répertoire précédent. Revenir au binaire précédemment validé seulement si sa version reste sûre. Ne jamais restaurer des données en écrasant les originaux.

## Sauvegarde et secours

Distinguer une création enregistrée, une intégrité vérifiée et une restauration testée. Examiner les volumes non cités et la capacité disponible. Avant toute intervention autorisée, prévoir un second support chiffré distinct et un moyen de secours hors ligne. Ne saisir aucune clé dans SEC LAB. Contrôler le catalogue et les empreintes d’échantillons, déconnecter le support. Tester le démarrage du média de récupération, puis restaurer sur une cible vide isolée. Vérifier démarrage et fichiers, dater les résultats et préserver les originaux.

## Nouveautés de la Release Candidate

Dans Paramètres, le bouton de création du raccourci Bureau utilise le chemin actuel du programme. Extraire au bon emplacement avant de le créer. Le raccourci reste après retrait du programme. Double-cliquer sur le bouclier dans la zone de notification pour restaurer la fenêtre réduite. Fermer termine la session.

La couverture par version complète le comptage des entrées. Le lot NVD associe dix références fixes à une sélection publique KEV. Les comparaisons utilisent ce lot pendant 30 jours au maximum et les différentiels pendant sept jours après leur dernière borne. Une plage compatible reste à confirmer. La consultation CVE.org porte sur une publication. Le collecteur privilégié reste désactivé.

## Dépendances

Dans Logiciels ou Remédiation, sélectionner un dossier applicatif par analyse. Les relevés chiffrés sont séparés des audits standards. Le parcours s’arrête à 120 000 entrées, 500 lignes ou 45 secondes entre opérations. Les dossiers masqués, les liens, les profils sensibles reconnus et les répertoires inaccessibles restent hors couverture. Ne jamais sélectionner un répertoire privé ou une sauvegarde. Les emplacements x64 ne décrivent ni le déploiement autonome, ni tous les composants x86. Les commandes du plan sont du texte. Le test de compatibilité vise uniquement le processus enfant et ne garantit pas la version finale choisie. Une suppression ne doit jamais reposer sur cette seule recherche.

## Utiliser la 1.0.0

La cible de recette est Windows 11 x64, build 26100, avec WPF, Windows PowerShell 5.1 et .NET Framework 4.8 ou supérieur. Les autres builds, Windows Server, ARM et Windows 10 ne sont pas certifiés. Extraire entièrement dans un dossier local neuf accessible en écriture. Lancer SEC-LAB.exe depuis un compte standard. Aucun support de lancement depuis une archive. Pour conserver les données dans le dossier extrait, utiliser SEC-LAB.exe --portable. Ne jamais partager un dossier utilisé.

Lancer un audit fonctionne hors ligne. À droite, Actualiser la base de vulnérabilités demande confirmation. Le téléchargement est manuel. Le bilan décrit les résultats par source. La date sous le bouton correspond à la dernière synchronisation différentielle NVD réussie dans ce profil de données. Elle ne garantit pas la fraîcheur des autres sources. Relancer un audit après actualisation. Les catalogues se complètent, sans démontrer que tous les logiciels ont été contrôlés.

Un changement par rapport au relevé précédent ne prouve aucune compromission. Comparer les dates et les preuves. Un accès refusé ou un journal absent laisse le contrôle indéterminé. Les détails déroulants et les filtres permettent de consulter les preuves sans navigateur. Les décisions restent locales. Les copies historiques peuvent partager le même profil en mode local. Éviter les écritures concurrentes depuis plusieurs versions.

Sur USB, utiliser une copie neuve de l’archive vérifiée, une lettre disponible et un support de confiance. Vérifier les empreintes après extraction. Tester hors ligne sur un compte standard, puis relire un rapport sur le même poste. Fermer avant éjection. Ne pas transférer la clé DPAPI ni supposer que le second poste pourra relire les relevés. Refaire le test sur un profil vierge avec une autre copie propre.

## Lire les résultats 1.0.0

Un produit identifié possède une correspondance éditeur/nom. Une fiche CPE atteste la présence du produit dans le référentiel. Un verdict de version exige une plage interprétable. Une évaluation partielle laisse des conditions sans réponse. « Évalué sur toutes les plages NVD locales » concerne seulement les règles présentes et interprétables de cet index. Un logiciel non évalué demeure inconnu. Une correspondance est une piste à confirmer. Les références génériques PURL sont générées à partir des identités locales et ne prouvent pas la présence d’un paquet distribué par son éditeur.

La base est vide dans le ZIP neuf. La première actualisation manuelle peut représenter plusieurs centaines de Mo. Pour chaque millésime depuis 2020, SEC LAB compare le condensat du manifeste NVD, lit le flux gzip si nécessaire, vérifie le SHA-256 décompressé et conserve une sélection de produits dans des générations locales DPAPI. Les années non disponibles sont à revoir. Les règles annuelles de plus de 30 jours sont écartées. Les différentiels NVD couvrent au maximum un jour par actualisation avec deux minutes de chevauchement. Le plafond de 2 000 fiches peut empêcher le rattrapage. Une publication ultérieure peut rendre une règle caduque. Les sources GitHub, OSV et MSRC sont partielles. Un identifiant KEV change la priorité de revue et ne confirme pas une exploitation locale.

## Tableau de bord et sécurité

Cliquer sur un compteur filtre les constats. Cliquer à nouveau rétablit les priorités. Les contrôles inconnus sont distincts des produits sans évaluation. Les CVE potentielles comptent les associations produit et bulletin. Les preuves détaillées sont limitées à 600 qualifications, dont des exclusions. Un tiret indique un compteur absent du rapport. Les plans fournissent des commandes fixes à lire et une projection indicative. Toute action système reste verrouillée.

Dans Monitoring, choisir une période puis Créations 4688 ou Terminaux. La lecture de Security peut être refusée même si la stratégie est active. Utiliser alors Aperçu EVTX sur une copie locale de confiance de 128 Mio maximum. Cet aperçu ne rejoint pas l’historique. Seuls sept champs sont demandés, sans arguments de commande. Les signatures concernent certains fichiers système actuels et ne prouvent pas l’identité du parent historique.

Les catalogues historiques NVD et le dictionnaire CPE sont filtrés localement. Les identités probables, les PURL génériques, les scores EPSS et les bulletins PSF orientent la revue. Ils ne prouvent ni l’exposition ni la présence d’un rétroportage.

## Suivi et diagnostic 1.0.0

Sur une priorité, choisir Reporter, Accepter temporairement ou Note et échéance. Toute décision doit être confirmée. Utiliser uniquement des notes sans information personnelle. Le suivi chiffré est lié au titre du constat. Une échéance dépassée est affichée au prochain rendu. Les niveaux de gravité ne sont pas modifiés. Dans Rapports et historique, Restaurer le suivi précédent recrée une version locale sans écraser les précédentes. Les actions Windows restent indisponibles.

Les conflits de paquet sont signalés. Consulter Non évalués pour les preuves à rechercher. La mise à jour des index annuels de génération antérieure peut nécessiter un téléchargement complet. Les conditions non interprétées restent à examiner. La référence Windows de décembre est datée et ne déclenche aucune recherche en ligne.

Le protocole de recette est indépendant du binaire. Les tests de communication fonctionnent avec deux extrémités dans un même processus standard. Aucun service élevé n’est installé.

## Particularités de la 1.0.0

Le rapprochement de Python Install Manager vérifie le lanceur de la distribution et sa DLL dans l’installation utilisateur standard x64. Les autres emplacements, environnements virtuels et distributions embarquées peuvent rester invisibles. Le rapprochement des bundles Windows Installer exige une relation enregistrée, une architecture concordante et une version pertinente. Il ne suffit pas pour compter une évaluation héritée. Déplier les démarches de vérification et le réexamen des conditions NVD dans le rapport local.

Le cache de travail local .local55 contient une sélection chiffrée des règles annuelles. La réutilisation exige une empreinte conforme de la génération et du périmètre. Une absence ou une incohérence entraîne la lecture des données annuelles. Les mesures de la génération et sa date de validité restent contrôlées. Le ZIP ne contient aucune donnée de poste.

Le collecteur et les réparations Windows sont exclus de ce binaire. Les diagnostics et décisions restent locaux. Relancer un audit pour vérifier toute correction. Voir Methode.md pour la note et ses limites.

## Surveillance manuelle

Désactivée au démarrage. Dans Monitoring, choisir Démarrer la surveillance. Une seule copie 1.0.0 peut surveiller le poste. Arrêter la surveillance annule la programmation et demande l’interruption du relevé. La fermeture attend le retour des appels Windows en cours. Une écriture déjà commencée se termine. Aucun mode de recette 24 h.

## RC.2

Les quatre compteurs de la page Vulnérabilités filtrent les CVE confirmées, à vérifier ou écartées et les produits non évalués. Dépliez les détails pour copier le lien officiel. Le rapport HTML propose aussi un lien direct. Pour Visual C++, comparez séparément le paquet déclaré et les copies de DLL observées par architecture. Une version seule ne confirme aucune CVE. Installation utilisateur dans `Programs\SEC LAB\1.0.0-rc.2`.

Une même CVE est comptée une fois dans les filtres. Un cas ouvert reste visible même si une autre copie est écartée. Les observations complémentaires ne créent pas de pénalité supplémentaire dans SL-1. La confiance reste distincte. Une collecte absente ou tronquée limite les conclusions. Les anciens rapports nécessitent un nouvel audit volontaire pour remplir les fiches.

Pour 7-Zip, Firefox, Thunderbird, Node.js, VLC et TeamViewer, le contrôle cible les chemins usuels sous Program Files et les DLL voisines. Un indicateur MSI du registre ne valide pas le paquet. Une signature vérifiée hors ligne ne démontre ni utilisation ni correction. Les dossiers personnalisés peuvent échapper au contrôle.
