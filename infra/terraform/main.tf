# Agentic AI Cybersecurity Incident Response - AWS Infrastructure
# Terraform configuration for production deployment

terraform {
  required_version = ">= 1.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Uncomment for remote state
  # backend "s3" {
  #   bucket = "your-terraform-state-bucket"
  #   key    = "cyber-defense/terraform.tfstate"
  #   region = "us-east-1"
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "agentic-cyber-defense"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}

# -----------------------------------------------------------------------------
# Variables
# -----------------------------------------------------------------------------

variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "production"
}

variable "vpc_cidr" {
  description = "VPC CIDR block"
  type        = string
  default     = "10.0.0.0/16"
}

variable "enable_bedrock" {
  description = "Enable Amazon Bedrock integration"
  type        = bool
  default     = true
}

# -----------------------------------------------------------------------------
# VPC and Networking
# -----------------------------------------------------------------------------

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "cyber-defense-vpc"
  }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "cyber-defense-igw"
  }
}

# Public subnets (for NAT Gateway, ALB)
resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]

  map_public_ip_on_launch = true

  tags = {
    Name = "cyber-defense-public-${count.index + 1}"
    Type = "public"
  }
}

# Private subnets (for ECS, RDS)
resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  availability_zone = data.aws_availability_zones.available.names[count.index]

  tags = {
    Name = "cyber-defense-private-${count.index + 1}"
    Type = "private"
  }
}

# NAT Gateway
resource "aws_eip" "nat" {
  domain = "vpc"

  tags = {
    Name = "cyber-defense-nat-eip"
  }
}

resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id

  tags = {
    Name = "cyber-defense-nat"
  }

  depends_on = [aws_internet_gateway.main]
}

# Route tables
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = {
    Name = "cyber-defense-public-rt"
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.main.id
  }

  tags = {
    Name = "cyber-defense-private-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# -----------------------------------------------------------------------------
# Security Groups
# -----------------------------------------------------------------------------

# Quarantine security group (blocks all traffic)
resource "aws_security_group" "quarantine" {
  name        = "cyber-defense-quarantine"
  description = "Quarantine security group - blocks all traffic"
  vpc_id      = aws_vpc.main.id

  # No ingress rules - blocks all inbound
  # No egress rules - blocks all outbound

  tags = {
    Name    = "cyber-defense-quarantine"
    Purpose = "incident-response-isolation"
  }
}

# ECS tasks security group
resource "aws_security_group" "ecs_tasks" {
  name        = "cyber-defense-ecs-tasks"
  description = "Security group for ECS Fargate tasks"
  vpc_id      = aws_vpc.main.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "cyber-defense-ecs-tasks"
  }
}

# -----------------------------------------------------------------------------
# SQS Queues
# -----------------------------------------------------------------------------

resource "aws_sqs_queue" "events" {
  name                       = "cyber-defense-events"
  visibility_timeout_seconds = 300
  message_retention_seconds  = 1209600 # 14 days

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.events_dlq.arn
    maxReceiveCount     = 3
  })

  tags = {
    Name = "cyber-defense-events"
  }
}

resource "aws_sqs_queue" "events_dlq" {
  name                      = "cyber-defense-events-dlq"
  message_retention_seconds = 1209600

  tags = {
    Name = "cyber-defense-events-dlq"
  }
}

# -----------------------------------------------------------------------------
# EventBridge Rule
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "cyber-defense-guardduty"
  description = "Route GuardDuty findings to incident response"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
  })

  tags = {
    Name = "cyber-defense-guardduty"
  }
}

resource "aws_cloudwatch_event_target" "guardduty_sqs" {
  rule      = aws_cloudwatch_event_rule.guardduty.name
  target_id = "SendToSQS"
  arn       = aws_sqs_queue.events.arn
}

resource "aws_sqs_queue_policy" "events" {
  queue_url = aws_sqs_queue.events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.events.arn
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = aws_cloudwatch_event_rule.guardduty.arn
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# DynamoDB (State Checkpoints)
# -----------------------------------------------------------------------------

resource "aws_dynamodb_table" "checkpoints" {
  name         = "cyber-defense-checkpoints"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "thread_id"
  range_key    = "checkpoint_id"

  attribute {
    name = "thread_id"
    type = "S"
  }

  attribute {
    name = "checkpoint_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = {
    Name = "cyber-defense-checkpoints"
  }
}

# -----------------------------------------------------------------------------
# SNS Topic (Notifications)
# -----------------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name = "cyber-defense-alerts"

  tags = {
    Name = "cyber-defense-alerts"
  }
}

# -----------------------------------------------------------------------------
# ECS Cluster
# -----------------------------------------------------------------------------

resource "aws_ecs_cluster" "main" {
  name = "cyber-defense"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = {
    Name = "cyber-defense"
  }
}

resource "aws_ecs_cluster_capacity_providers" "main" {
  cluster_name = aws_ecs_cluster.main.name

  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    base              = 1
    weight            = 100
    capacity_provider = "FARGATE"
  }
}

# -----------------------------------------------------------------------------
# IAM Role for ECS Tasks
# -----------------------------------------------------------------------------

resource "aws_iam_role" "ecs_task_execution" {
  name = "cyber-defense-ecs-execution"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "ecs_task" {
  name = "cyber-defense-ecs-task"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "ecs_task" {
  name = "cyber-defense-task-policy"
  role = aws_iam_role.ecs_task.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeSecurityGroups",
          "ec2:ModifyInstanceAttribute",
          "ec2:CreateNetworkAclEntry",
          "ec2:DeleteNetworkAclEntry"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "ssm:SendCommand",
          "ssm:GetCommandInvocation"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "sns:Publish"
        ]
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes"
        ]
        Resource = aws_sqs_queue.events.arn
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:Query"
        ]
        Resource = aws_dynamodb_table.checkpoints.arn
      },
      {
        # Claude 5.5 inference profiles for tiered model routing
        Effect = "Allow"
        Action = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream"
        ]
        Resource = [
          # Cross-region inference profiles for Claude 5.5
          "arn:aws:bedrock:*::foundation-model/anthropic.claude-haiku-5-5",
          "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-5-5",
          "arn:aws:bedrock:*::foundation-model/anthropic.claude-opus-5-5",
          # Global inference profile ARNs (prefix with region)
          "arn:aws:bedrock:*:*:inference-profile/global.anthropic.claude-haiku-5-5",
          "arn:aws:bedrock:*:*:inference-profile/global.anthropic.claude-sonnet-5-5",
          "arn:aws:bedrock:*:*:inference-profile/global.anthropic.claude-opus-5-5"
        ]
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# CloudWatch Log Group
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "ecs" {
  name              = "/ecs/cyber-defense"
  retention_in_days = 30

  tags = {
    Name = "cyber-defense-ecs-logs"
  }
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.main.id
}

output "quarantine_sg_id" {
  description = "Quarantine security group ID"
  value       = aws_security_group.quarantine.id
}

output "sqs_queue_url" {
  description = "SQS queue URL for events"
  value       = aws_sqs_queue.events.url
}

output "sns_topic_arn" {
  description = "SNS topic ARN for alerts"
  value       = aws_sns_topic.alerts.arn
}

output "dynamodb_table_name" {
  description = "DynamoDB table for checkpoints"
  value       = aws_dynamodb_table.checkpoints.name
}

output "ecs_cluster_name" {
  description = "ECS cluster name"
  value       = aws_ecs_cluster.main.name
}

# -----------------------------------------------------------------------------
# Data Sources
# -----------------------------------------------------------------------------

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}
