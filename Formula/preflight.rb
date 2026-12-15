class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.3.3"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_darwin_arm64"
      sha256 "c58021bf74f26b59f160bab94591d1fbc34c19d7bd6c765f8d0a657970895cc9"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_darwin_amd64"
      sha256 "97cf7d347d0793b2b92741bc743dd1a635bf3358ef92ebfe5bfa3eb14a8fe4b5"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_linux_arm64"
      sha256 "be56ef69876e3e9c306ee9ee806fb4ff4e914443c647151f1ef554e64e2ea207"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_linux_amd64"
      sha256 "f67141a80a980de5807ee75991888a67bd824576d450f6b65656aee0dc3ce090"
    end
  end

  def install
    bin.install Dir["preflight_0.3.3_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.3.3", shell_output("#{bin}/preflight version")
  end
end
