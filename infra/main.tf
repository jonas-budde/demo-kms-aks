terraform {
  required_version = ">= 1.10"
  required_providers {
    azapi  = { source = "Azure/azapi", version = "~> 2.0" }
    random = { source = "hashicorp/random", version = "~> 3.0" }
    time   = { source = "hashicorp/time", version = "~> 0.12" }
  }
}

provider "azapi" {
  subscription_id = var.subscription_id
}

variable "subscription_id" { type = string }
variable "location" {
  type    = string
  default = "swedencentral"
}
variable "prefix" {
  type    = string
  default = "kmsaks"
}
variable "node_vm_size" {
  type    = string
  default = "Standard_D2ads_v7"
}
variable "kubernetes_version" {
  type    = string
  default = "1.36"
}

# none         = no KMS data encryption block
# pmk          = platform-managed keys
# cmk-public   = customer-managed key, Key Vault reachable from the internet
# cmk-private  = customer-managed key, Key Vault firewall on, trusted services only
variable "kms_mode" {
  type    = string
  default = "pmk"
  validation {
    condition     = contains(["none", "pmk", "cmk-public", "cmk-private"], var.kms_mode)
    error_message = "kms_mode must be none, pmk, cmk-public or cmk-private."
  }
}

# Used by the failure test: the key stays in the vault, only its state changes.
variable "cluster_tags" {
  type        = map(string)
  default     = {}
  description = "Changing a tag triggers a cluster reconcile, used by the failure test."
}

variable "allowed_ips" {
  type        = list(string)
  default     = []
  description = "Public IPs allowed through the Key Vault firewall (only needed for day 2 data plane access in cmk-private)."
}

variable "key_enabled" {
  type    = bool
  default = true
}

variable "grant_kv_reader" {
  type        = bool
  default     = false
  description = "Assign Key Vault Reader to the cluster identity (migration Learn article)."
}

variable "grant_kv_contributor" {
  type        = bool
  default     = true
  description = "Assign Key Vault Contributor to the cluster identity (main Learn article). Set false to test Crypto User alone."
}

locals {
  api_version = "2026-07-01"
  use_cmk     = startswith(var.kms_mode, "cmk")
  private_kv  = var.kms_mode == "cmk-private"

  # Built-in role definition IDs
  role_kv_crypto_user = "12338af0-0e69-4776-bea7-57ae8d297424"
  role_kv_contributor = "f25e0fa2-a7c8-4377-a976-54943a77a395"
  role_kv_reader      = "21090545-7ca7-4776-b22c-e363652d74d2"
  role_kv_officer     = "14b46e9e-c2b7-41b4-b07b-48a6ebf60603"

  security_profile = merge(
    var.kms_mode == "none" ? {} : {
      kubernetesResourceObjectEncryptionProfile = { infrastructureEncryption = "Enabled" }
    },
    var.kms_mode == "none" ? {} : {
      # azapi does not detect removed properties, so CMK is disabled explicitly for pmk
      azureKeyVaultKms = {
        enabled               = local.use_cmk
        keyId                 = local.use_cmk ? azapi_resource.key.output.properties.keyUri : null
        keyVaultNetworkAccess = local.use_cmk ? (local.private_kv ? "Private" : "Public") : null
        keyVaultResourceId    = local.use_cmk ? azapi_resource.vault.id : null
      }
    }
  )
}

data "azapi_client_config" "current" {}

resource "random_string" "suffix" {
  length  = 5
  upper   = false
  special = false
}

resource "azapi_resource" "rg" {
  type      = "Microsoft.Resources/resourceGroups@2024-03-01"
  name      = "${var.prefix}-rg"
  location  = var.location
  parent_id = "/subscriptions/${var.subscription_id}"
}

resource "azapi_resource" "identity" {
  type      = "Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31"
  name      = "${var.prefix}-id"
  location  = var.location
  parent_id = azapi_resource.rg.id

  response_export_values = ["properties.principalId"]
}

resource "azapi_resource" "law" {
  type      = "Microsoft.OperationalInsights/workspaces@2023-09-01"
  name      = "${var.prefix}-law"
  location  = var.location
  parent_id = azapi_resource.rg.id

  body = {
    properties = {
      sku             = { name = "PerGB2018" }
      retentionInDays = 30
    }
  }
}

# The vault is always created. Only the cluster profile follows kms_mode, so a
# migration never destroys a vault that the cluster still references.
resource "azapi_resource" "vault" {
  type      = "Microsoft.KeyVault/vaults@2024-11-01"
  name      = "${var.prefix}kv${random_string.suffix.result}"
  location  = var.location
  parent_id = azapi_resource.rg.id

  body = {
    properties = {
      tenantId                  = data.azapi_client_config.current.tenant_id
      sku                       = { family = "A", name = "standard" }
      enableRbacAuthorization   = true
      enableSoftDelete          = true
      softDeleteRetentionInDays = 7
      publicNetworkAccess       = local.private_kv && length(var.allowed_ips) == 0 ? "Disabled" : "Enabled"
      networkAcls = {
        defaultAction = local.private_kv ? "Deny" : "Allow"
        bypass        = "AzureServices"
        ipRules       = [for ip in var.allowed_ips : { value = ip }]
      }
    }
  }
}

# The key is created through the ARM control plane, so no data plane access
# (and no Key Vault Crypto Officer role for the deployer) is needed.
resource "azapi_resource" "key" {
  type      = "Microsoft.KeyVault/vaults/keys@2024-11-01"
  name      = "etcd-kek"
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      kty        = "RSA"
      keySize    = 2048
      attributes = { enabled = var.key_enabled }
    }
  }

  response_export_values = ["properties.keyUri", "properties.keyUriWithVersion"]
}

resource "azapi_resource" "ra_crypto_user" {
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  name      = uuidv5("url", "${azapi_resource.vault.id}/${azapi_resource.identity.name}/crypto-user")
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      roleDefinitionId = "/subscriptions/${var.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/${local.role_kv_crypto_user}"
      principalId      = azapi_resource.identity.output.properties.principalId
      principalType    = "ServicePrincipal"
    }
  }
}

resource "azapi_resource" "ra_kv_contributor" {
  count     = var.grant_kv_contributor ? 1 : 0
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  name      = uuidv5("url", "${azapi_resource.vault.id}/${azapi_resource.identity.name}/kv-contributor")
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      roleDefinitionId = "/subscriptions/${var.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/${local.role_kv_contributor}"
      principalId      = azapi_resource.identity.output.properties.principalId
      principalType    = "ServicePrincipal"
    }
  }
}

resource "azapi_resource" "ra_kv_reader" {
  count     = var.grant_kv_reader ? 1 : 0
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  name      = uuidv5("url", "${azapi_resource.vault.id}/${azapi_resource.identity.name}/kv-reader")
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      roleDefinitionId = "/subscriptions/${var.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/${local.role_kv_reader}"
      principalId      = azapi_resource.identity.output.properties.principalId
      principalType    = "ServicePrincipal"
    }
  }
}

resource "azapi_resource" "ra_deployer_officer" {
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  name      = uuidv5("url", "${azapi_resource.vault.id}/${data.azapi_client_config.current.object_id}/officer")
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      roleDefinitionId = "/subscriptions/${var.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/${local.role_kv_officer}"
      principalId      = data.azapi_client_config.current.object_id
      principalType    = "User"
    }
  }
}

resource "time_sleep" "rbac" {
  create_duration = "60s"
  depends_on      = [azapi_resource.ra_crypto_user, azapi_resource.ra_kv_contributor, azapi_resource.ra_kv_reader]
  triggers        = { contributor = var.grant_kv_contributor, reader = var.grant_kv_reader }
}

# Audit log: WrapKey/UnwrapKey calls prove that the cluster really uses the key.
resource "azapi_resource" "vault_diag" {
  type      = "Microsoft.Insights/diagnosticSettings@2021-05-01-preview"
  name      = "audit"
  parent_id = azapi_resource.vault.id

  body = {
    properties = {
      workspaceId = azapi_resource.law.id
      logs        = [{ categoryGroup = "audit", enabled = true }]
    }
  }
}

resource "azapi_resource" "aks" {
  type      = "Microsoft.ContainerService/managedClusters@${local.api_version}"
  name      = "${var.prefix}-aks"
  location  = var.location
  parent_id = azapi_resource.rg.id

  identity {
    type         = "UserAssigned"
    identity_ids = [azapi_resource.identity.id]
  }

  tags = var.cluster_tags

  body = {
    sku = { name = "Base", tier = "Free" }
    properties = {
      kubernetesVersion = var.kubernetes_version
      dnsPrefix         = "${var.prefix}-${random_string.suffix.result}"
      agentPoolProfiles = [{
        name   = "system"
        mode   = "System"
        count  = 1
        vmSize = var.node_vm_size
        osType = "Linux"
      }]
      networkProfile = {
        networkPlugin     = "azure"
        networkPluginMode = "overlay"
      }
      securityProfile = local.security_profile
    }
  }

  # The embedded azapi schema may not know this API version yet.
  schema_validation_enabled = false

  response_export_values = ["properties.securityProfile", "properties.provisioningState", "properties.currentKubernetesVersion"]

  depends_on = [time_sleep.rbac, azapi_resource.vault_diag]
}

resource "azapi_resource_action" "creds" {
  type                   = "Microsoft.ContainerService/managedClusters@${local.api_version}"
  resource_id            = azapi_resource.aks.id
  action                 = "listClusterAdminCredential"
  method                 = "POST"
  response_export_values = ["kubeconfigs"]
}

output "resource_group" { value = azapi_resource.rg.name }
output "cluster" { value = azapi_resource.aks.name }
output "vault" { value = azapi_resource.vault.name }
output "key_uri" { value = azapi_resource.key.output.properties.keyUri }
output "law_id" { value = azapi_resource.law.id }
output "security_profile" { value = azapi_resource.aks.output.properties.securityProfile }
output "k8s_version" { value = azapi_resource.aks.output.properties.currentKubernetesVersion }
output "kubeconfig" {
  sensitive = true
  value     = base64decode(azapi_resource_action.creds.output.kubeconfigs[0].value)
}
