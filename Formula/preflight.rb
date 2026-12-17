class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.5.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.1/preflight_0.5.1_darwin_arm64"
      sha256 "e6ebc29a3bf477cefdd7490fcb36c12dd4c088dd29ffa9626b2f5e21b7394c79"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.1/preflight_0.5.1_darwin_amd64"
      sha256 "30381c5ddf93eb2fa92fd28f20ae5ae34ba9e3786ddebf9f6b563753305b5f93"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.1/preflight_0.5.1_linux_arm64"
      sha256 "2e785133d1a4b88264ea33921a4f2fb15808381a20ac7055fdaffdf8ebe729eb"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.1/preflight_0.5.1_linux_amd64"
      sha256 "1f2be0cee45666365d2116b7a77fbc4412723d0605f1ac059dc2f94c0061f6c5"
    end
  end

  def install
    bin.install Dir["preflight_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.5.1", shell_output("#{bin}/preflight version")
  end
end
