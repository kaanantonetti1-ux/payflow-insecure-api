terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

resource "google_storage_bucket" "payflow_invoices" {
  # checkov:skip=CKV_GCP_62:Dedicated logging bucket not provisioned in this lab.

  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

resource "google_compute_firewall" "allow_ssh_and_db_internal" {
  name    = "payflow-allow-admin-internal"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22", "5432"]
  }

  source_ranges = ["10.0.0.0/8"]
}

resource "google_sql_database_instance" "payflow_db" {
  # checkov:skip=CKV_GCP_79:PostgreSQL 15 retained for the lab. Major upgrades require compatibility testing.

  name             = "payflow-postgres-prod"
  database_version = "POSTGRES_15"
  region           = "europe-west1"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false
      private_network = "projects/payflow-fintech-prod/global/networks/default"
      require_ssl     = true
    }

    backup_configuration {
      enabled = true
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "log_min_messages"
      value = "error"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }
  }
}