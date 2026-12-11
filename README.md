# AKS KMS data encryption (PMK and CMK) with AzAPI

OpenTofu and AzAPI code to switch an AKS cluster between no KMS, platform-managed keys (PMK) and customer-managed keys (CMK) with a private or public Key Vault. Select the mode with the variable `kms_mode` (`none`, `pmk`, `cmk-public`, `cmk-private`). Start from `example.tfvars` and run `tofu apply` in `infra/`.

The measurements and the findings are in the blog post: [AKS KMS Data Encryption in Practice](https://jonas.garden/posts/aks-kms-data-encryption/)
