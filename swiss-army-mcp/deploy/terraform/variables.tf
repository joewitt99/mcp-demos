variable "aws_region" {
  description = "AWS region for every resource. Must match the ACM cert region."
  type        = string
}

variable "hostname" {
  description = "Public hostname this stack serves (e.g. swiss-army-mcp.bridge.oktaproserv.com)."
  type        = string
}

variable "cert_arn" {
  description = "ARN of an existing ACM cert covering var.hostname, in var.aws_region."
  type        = string
}

variable "hosted_zone_id" {
  description = "Route 53 hosted zone ID for the parent domain."
  type        = string
}

variable "create_vpc" {
  description = "When true, Terraform provisions a minimal demo VPC (IGW + 2 public subnets) and ignores vpc_id/public_subnet_ids/task_subnet_ids. When false, those three are required."
  type        = bool
  default     = false
}

variable "new_vpc_cidr" {
  description = "CIDR block to use when create_vpc=true. Subnets are carved as /20s in the first two available AZs."
  type        = string
  default     = "10.42.0.0/16"
}

variable "availability_zones" {
  description = "AZs to use for the created subnets when create_vpc=true. Provide at least 2 (e.g. [\"us-east-1a\", \"us-east-1b\"]). If empty (default), Terraform calls DescribeAvailabilityZones to auto-pick — set this explicitly if your IAM role denies that call."
  type        = list(string)
  default     = []
}

variable "vpc_id" {
  description = "Existing VPC for ALB + tasks. Required when create_vpc=false."
  type        = string
  default     = null
}

variable "public_subnet_ids" {
  description = "Public subnets (2+ AZs) for the ALB. Required when create_vpc=false."
  type        = list(string)
  default     = []
}

variable "task_subnet_ids" {
  description = "Subnets where Fargate tasks run. Use private+NAT for prod, or the public subnets with assign_public_ip=true. Required when create_vpc=false."
  type        = list(string)
  default     = []
}

variable "assign_public_ip" {
  description = "Whether tasks get a public IP. Ignored when create_vpc=true (forced to true since the created VPC has no NAT). Set true for bring-your-own public subnets without NAT."
  type        = bool
  default     = false
}

variable "image_tag" {
  description = "Tag of the joewitt99/swiss-army-mcp image to deploy. Pin a version for stability — do not use `latest`, which moves."
  type        = string
  default     = "1.3.0"
}

variable "tenants_prefix" {
  description = "SSM Parameter Store path prefix for per-tenant config blobs. Must end with /."
  type        = string
  default     = "/swiss-army-mcp/tenants/"
}

variable "task_cpu" {
  description = "Fargate CPU units (256 = 0.25 vCPU)."
  type        = string
  default     = "256"
}

variable "task_memory" {
  description = "Fargate memory in MB."
  type        = string
  default     = "512"
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 14
}

variable "stateless_http" {
  description = "Run the MCP Streamable HTTP transport stateless (sets FASTMCP_STATELESS_HTTP). No Mcp-Session-Id is issued and every request is self-contained, so requests can land on any task. Required when desired_count > 1: in stateful mode a session lives only on the task that handled `initialize`, and other tasks answer 404 Session not found. Set false to exercise client-side session recovery on a single task."
  type        = bool
  default     = true
}

variable "desired_count" {
  description = "Number of Fargate tasks behind the ALB. Values above 1 need stateless_http = true."
  type        = number
  default     = 1

  validation {
    condition     = var.desired_count >= 1
    error_message = "desired_count must be at least 1."
  }
}

variable "name" {
  description = "Name prefix for every resource in this stack (ALB, target group, ECS cluster/service, IAM roles, SGs, log group). Must be unique per stack in the same account+region — change it when running a second instance alongside the first. Keep the default for the original stack so Terraform sees no renames."
  type        = string
  default     = "swiss-army-mcp"

  validation {
    condition     = can(regex("^[a-zA-Z0-9-]{1,28}$", var.name)) && !startswith(var.name, "-") && !endswith(var.name, "-")
    error_message = "name must be 1-28 alphanumeric/hyphen characters and may not start or end with a hyphen (ALB and target group names are capped at 32 chars, and this module appends -alb / -task-sg)."
  }
}
