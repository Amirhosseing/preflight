class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.4.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.0/preflight_0.4.0_darwin_arm64"
      sha256 "1bab331865e121eb0f0a766bdaf843030b28dfd83dc9d4233e8f57cf6632ab0d"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.0/preflight_0.4.0_darwin_amd64"
      sha256 "15574464e18ba40fd754f902c43ab32ef6549f9a5bd058033570eddde28028d4"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.0/preflight_0.4.0_linux_arm64"
      sha256 "85827bcc3c1b0288186b343116cd7a0dd0a3fb41e71122d78ec7edf23c8ff69b"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.0/preflight_0.4.0_linux_amd64"
      sha256 "d7c9dbc451f3043f792118e8519076d9f661f44f2684253450758948ef59d1ea"
    end
  end

  def install
    bin.install Dir["preflight_0.3.3_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.4.0", shell_output("#{bin}/preflight version")
  end
end
