class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.4.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.1/preflight_0.4.1_darwin_arm64"
      sha256 "7c9f06b1c91f6c7e297ab843af2652d958402d030952ea0ef2fdd0a71e610f6d"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.1/preflight_0.4.1_darwin_amd64"
      sha256 "d863396698f8154e5493d4bc7f9bfca264734100cee760551423275da9e02470"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.1/preflight_0.4.1_linux_arm64"
      sha256 "4eee88c68b1a1ab01bc144d9c2f3ae5a70f9fd5ef85aeacdc5fd0ef1b13184c0"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.4.1/preflight_0.4.1_linux_amd64"
      sha256 "13b9dbd4af9a445beabb535d43d4cb91ed2a10b9e036dd492e350b5e19dec0cd"
    end
  end

  def install
    bin.install Dir["preflight_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.4.1", shell_output("#{bin}/preflight version")
  end
end
