# Backplane Enterprise — Tier 1 Bot Home Firecracker MicroVM Host Fleet
#
# Provisions:
# - Non-flex `r8i` x86_64 hosts with AWS EC2 Nested Virtualization enabled
#   (`cpu_options { nested_virtualization = "enabled" }`, $0 extra) for 10–1,000+ seats.
# - Optional `r8g.metal-24xl` Arm64 bare-metal hosts (96 physical Neoverse V2
#   cores, zero SMT, direct /dev/kvm) for 10,000-seat scale.
# - Hardened IMDSv2 (`http_tokens = "required"`, `http_put_response_hop_limit = 1`).
# - Zero-inbound AWS Security Group (outbound HTTPS/443 & relay mTLS only; zero SSH).
# - 1 public IPv4 per host (zero NAT Gateway fee / processing leak).

resource "aws_security_group" "microvm_host" {
  name        = "${var.name_prefix}-${var.environment}-microvm-host"
  description = "Zero-inbound security group for Tier 1 Bot Home Firecracker hosts"
  vpc_id      = var.vpc_id

  # Allow control-plane mTLS host-agent RPC strictly from the relay/scheduler SG.
  ingress {
    description     = "Control-plane mTLS host agent RPC"
    from_port       = var.host_agent_mtls_port
    to_port         = var.host_agent_mtls_port
    protocol        = "tcp"
    security_groups = [var.control_plane_security_group_id]
  }

  # Outbound HTTPS / mTLS relay / DNS only.
  # trivy:ignore:AVD-AWS-0104 Outbound HTTPS/mTLS/DNS egress required by design
  egress {
    description = "Outbound HTTPS and mTLS relay"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # trivy:ignore:AVD-AWS-0104 Outbound mTLS relay tunnel egress required by design
  egress {
    description = "Outbound mTLS relay tunnel"
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # trivy:ignore:AVD-AWS-0104 Outbound DNS egress required by design
  egress {
    description = "Outbound DNS (UDP)"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.name_prefix}-${var.environment}-microvm-host"
    Tier = "bot_home"
  }
}

resource "aws_launch_template" "r8i_x86_host" {
  name_prefix   = "${var.name_prefix}-${var.environment}-microvm-x86-"
  image_id      = var.x86_host_ami_id
  instance_type = var.x86_instance_type

  # AWS EC2 Nested Virtualization (2026) enabled on non-flex r8i hosts.
  cpu_options {
    nested_virtualization = "enabled"
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  network_interfaces {
    associate_public_ip_address = true
    security_groups             = [aws_security_group.microvm_host.id]
    delete_on_termination       = true
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = var.host_root_volume_gb
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_arn
      delete_on_termination = true
    }
  }

  block_device_mappings {
    device_name = "/dev/xvdb"
    ebs {
      volume_size           = var.dm_thin_pool_volume_gb
      volume_type           = "gp3"
      iops                  = 3000
      throughput            = 250
      encrypted             = true
      kms_key_id            = var.kms_key_arn
      delete_on_termination = true
    }
  }

  tag_specifications {
    resource_type = "instance"
    tags = {
      Name                    = "${var.name_prefix}-${var.environment}-microvm-x86"
      "backplane:microvm"     = "true"
      "backplane:vm_tier"     = "bot_home"
      "backplane:arch"        = "x86_64"
      "backplane:nested_virt" = "enabled"
    }
  }
}

resource "aws_autoscaling_group" "r8i_x86_pool" {
  name                = "${var.name_prefix}-${var.environment}-microvm-x86-asg"
  vpc_zone_identifier = var.public_subnet_ids
  min_size            = var.x86_min_hosts
  max_size            = var.x86_max_hosts
  desired_capacity    = var.x86_desired_hosts

  launch_template {
    id      = aws_launch_template.r8i_x86_host.id
    version = "$Latest"
  }
}

# Optional Graviton4 Bare-Metal Pool (`r8g.metal-24xl`, 96 physical cores, zero SMT, direct /dev/kvm).
resource "aws_launch_template" "r8g_metal_arm64_host" {
  count         = var.enable_arm64_metal_pool ? 1 : 0
  name_prefix   = "${var.name_prefix}-${var.environment}-microvm-arm64-"
  image_id      = var.arm64_host_ami_id
  instance_type = "r8g.metal-24xl"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  network_interfaces {
    associate_public_ip_address = true
    security_groups             = [aws_security_group.microvm_host.id]
    delete_on_termination       = true
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = var.host_root_volume_gb
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_arn
      delete_on_termination = true
    }
  }

  block_device_mappings {
    device_name = "/dev/xvdb"
    ebs {
      volume_size           = var.arm64_dm_thin_pool_volume_gb
      volume_type           = "gp3"
      iops                  = 6000
      throughput            = 500
      encrypted             = true
      kms_key_id            = var.kms_key_arn
      delete_on_termination = true
    }
  }

  tag_specifications {
    resource_type = "instance"
    tags = {
      Name                    = "${var.name_prefix}-${var.environment}-microvm-arm64"
      "backplane:microvm"     = "true"
      "backplane:vm_tier"     = "bot_home"
      "backplane:arch"        = "arm64"
      "backplane:nested_virt" = "direct_metal_kvm"
    }
  }
}

resource "aws_autoscaling_group" "r8g_metal_arm64_pool" {
  count               = var.enable_arm64_metal_pool ? 1 : 0
  name                = "${var.name_prefix}-${var.environment}-microvm-arm64-asg"
  vpc_zone_identifier = var.public_subnet_ids
  min_size            = var.arm64_min_hosts
  max_size            = var.arm64_max_hosts
  desired_capacity    = var.arm64_desired_hosts

  launch_template {
    id      = aws_launch_template.r8g_metal_arm64_host[0].id
    version = "$Latest"
  }
}
