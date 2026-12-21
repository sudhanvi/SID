resource "aws_security_group" "public_admin" {
  name = "public-admin"
  ingress {
    description = "All public traffic including admin access"
    cidr_blocks = ["0.0.0.0/0"]
    protocol    = "-1"
    from_port   = 0
    to_port     = 65535
  }
}

resource "aws_s3_bucket_acl" "public" {
  bucket = "example-bucket"
  acl    = "public-read-write"
}

resource "aws_db_instance" "database" {
  identifier          = "example-db"
  publicly_accessible = true
}
