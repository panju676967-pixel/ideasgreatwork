"""
Database Seeding Script for OFFERtrust
Creates initial demo companies, users, and realistic sample data.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.init_db import init_db_and_seed


def seed_database():
    print("Initializing OFFERtrust database with idempotent seed...")
    init_db_and_seed()
    print("Database seeding completed successfully!")
    print("\n=================================================================")
    print("SAMPLE CREDENTIALS SUMMARY:")
    print("=================================================================")
    print("Role             | Email                        | Password")
    print("-----------------------------------------------------------------")
    print("candidate        | candidate.user@example.com   | U4GnIS5BDjE5S3c!")
    print("hr               | hr@acme.com                  | KzEx!74oBoVgtqhd")
    print("company_admin    | company_admin@acme.com       | 0r!fPcaA36KQZ8hG")
    print("admin            | platform.admin@example.com   | xHER6Y!W7P2JRkyG")
    print("=================================================================")


if __name__ == "__main__":
    seed_database()
