# Homebrew Formula for CloakVault (macOS Apple Silicon & Linux)
#
# After publishing a GitHub Release, update `sha256` from `SHA256SUMS.txt`.
#
# Install locally:
#   brew install ./packaging/homebrew/cloakvault.rb

class Cloakvault < Formula
  desc "100% local, reversible AI privacy shield & true document/metadata redactor"
  homepage "https://cloakvault.andacbasaran.com"
  version "1.0.0"
  license "MIT"

  on_macos do
    url "https://github.com/Andacbasaran/CloakVault/releases/download/v#{version}/CloakVault-v#{version}-macOS-arm64.tar.gz"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_TXT"
  end

  on_linux do
    url "https://github.com/Andacbasaran/CloakVault/releases/download/v#{version}/CloakVault-v#{version}-Linux-x86_64.tar.gz"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_TXT"
  end

  def install
    bin.install "cloakvault"
    bin.install_symlink "cloakvault" => "cloak"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cloakvault --version")
  end
end
