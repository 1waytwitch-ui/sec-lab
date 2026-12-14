# Authenticode

Les deux exécutables de la RC sont non signés. Aucun certificat de publication approuvé n’est configuré dans Trust.cs. Les mises à jour de binaires restent verrouillées.

Pour une livraison autorisée, faire vérifier l’identité du titulaire auprès d’un fournisseur de signature de code reconnu. Protéger la clé dans un dispositif ou un service de signature contrôlé et séparer compilation et autorisation. Ne stocker ni clé ni mot de passe dans le dépôt. Utiliser SignTool du SDK Windows, le certificat approuvé du magasin, SHA-256 et le serveur d’horodatage RFC 3161 indiqué par le fournisseur. Signer SEC-LAB.exe après Build et avant Package, puis signer Setup. Regénérer le manifeste externe après cette seconde signature. Remplacer le test qui exige la RC non signée par un contrôle du signataire approuvé avant cette future construction.

~~~powershell
Get-AuthenticodeSignature .\SEC-LAB.exe | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
Get-AuthenticodeSignature .\SEC-LAB-Setup-1.0.0.exe | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
~~~

Contrôler le nom, l’empreinte du certificat, la chaîne, l’horodatage et la révocation sur un poste propre. Répéter la recette. Une signature renseigne sur l’origine et l’intégrité. Elle ne garantit pas un comportement sûr.
