resource "aws_instance" "i" {
  metadata_options {
    http_tokens = "optional"
  }
}
