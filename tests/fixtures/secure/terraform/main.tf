resource "aws_security_group" "private_admin" {
  name = "private-admin"
  ingress {
    description = "SSH from approved corporate network only"
    cidr_blocks = ["10.20.0.0/16"]
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
  }
  ingress {
    description = "Public HTTPS only"
    cidr_blocks = ["0.0.0.0/0"]
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
  }
}

resource "aws_s3_bucket_acl" "private" {
  bucket = "example-private-bucket"
  acl    = "private"
}

resource "aws_db_instance" "database" {
  identifier          = "example-private-db"
  publicly_accessible = false
}
