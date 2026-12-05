output "security_group_id" {
  description = "Zero-inbound security group ID attached to Tier 1 Bot Home Firecracker hosts"
  value       = aws_security_group.microvm_host.id
}

output "x86_asg_name" {
  description = "Auto Scaling Group name for non-flex r8i x86_64 NestedVirtualization hosts"
  value       = aws_autoscaling_group.r8i_x86_pool.name
}

output "arm64_metal_asg_name" {
  description = "Auto Scaling Group name for r8g.metal-24xl bare-metal hosts (when enabled)"
  value       = var.enable_arm64_metal_pool ? aws_autoscaling_group.r8g_metal_arm64_pool[0].name : null
}
