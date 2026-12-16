class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.3.4"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.4/preflight_0.3.4_darwin_arm64"
      sha256 "0bfc04ebad4f7e19813c0d49d2461d896e828e1348828fa0936c3b8eb5a7b2ac"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.4/preflight_0.3.4_darwin_amd64"
      sha256 "ec65b9462f62eb0ef4e4535b4d84fbff5a344bdeaa4a8fb8d580328d889e9980"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.4/preflight_0.3.4_linux_arm64"
      sha256 "1b716ebbf42abe7971aa52bcaf72ee1705f4a3e58ff904d5a1fabe8650d72bdc"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.4/preflight_0.3.4_linux_amd64"
      sha256 "fc76fa8f4808b0d74e36a5a97f05fad663613da27b1cc2dba0518c22dc1e6a0f"
    end
  end

  def install
    bin.install Dir["preflight_0.3.3_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.3.4", shell_output("#{bin}/preflight version")
  end
end
