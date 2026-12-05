variable "name_prefix" {
  type        = string
  description = "Resource name prefix"
  default     = "bp-ent"
}

variable "environment" {
  type        = string
  description = "Deployment environment (prod, staging)"
  default     = "prod"
}

variable "vpc_id" {
  type        = string
  description = "VPC ID where Tier 1 Bot Home Firecracker hosts run"
}

variable "public_subnet_ids" {
  type        = list(string)
  description = "Public subnet IDs across 2+ AZs (1 IPv4 per host, zero NAT Gateway)"
}

variable "control_plane_security_group_id" {
  type        = string
  description = "Security group ID of the control-plane relay/scheduler allowed to reach host mTLS agent"
}

variable "host_agent_mtls_port" {
  type        = number
  description = "TCP port for the Firecracker host mTLS agent"
  default     = 9443
}

variable "kms_key_arn" {
  type        = string
  description = "KMS CMK ARN for encrypting host EBS volumes"
}

variable "x86_host_ami_id" {
  type        = string
  description = "Hardened Amazon Linux 2023 / Bottlerocket x86_64 AMI with Firecracker + jailer + nftables"
}

variable "x86_instance_type" {
  type        = string
  description = "Non-flex r8i instance type (e.g. r8i.large or r8i.2xlarge) with NestedVirtualization=enabled"
  default     = "r8i.large"

  validation {
    condition     = can(regex("^r8i\\.(large|xlarge|2xlarge|4xlarge|8xlarge)$", var.x86_instance_type))
    error_message = "Use non-flex r8i instances (r8i.large through r8i.8xlarge) for deterministic sustained CPU."
  }
}

variable "x86_min_hosts" {
  type    = number
  default = 2
}

variable "x86_max_hosts" {
  type    = number
  default = 12
}

variable "x86_desired_hosts" {
  type    = number
  default = 2
}

variable "host_root_volume_gb" {
  type    = number
  default = 40
}

variable "dm_thin_pool_volume_gb" {
  type    = number
  default = 200
}

variable "enable_arm64_metal_pool" {
  type        = bool
  description = "Enable Graviton4 r8g.metal-24xl bare-metal pool for 10k-seat scale"
  default     = false
}

variable "arm64_host_ami_id" {
  type    = string
  default = ""
}

variable "arm64_min_hosts" {
  type    = number
  default = 2
}

variable "arm64_max_hosts" {
  type    = number
  default = 10
}

variable "arm64_desired_hosts" {
  type    = number
  default = 2
}

variable "arm64_dm_thin_pool_volume_gb" {
  type    = number
  default = 4800
}
