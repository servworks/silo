local make = oslo.make

make.recipe { name = "build", desc = "build silo",
  run = function() sh.cargo("build", "--all-targets") end }
make.alias("b", "build")

make.recipe { name = "run", desc = "start silo serve with server.toml (copy config/server.example.toml first)",
  run = function()
    assert(oslo.run { "test", "-f", "server.toml" }.ok,
      "server.toml is missing; copy config/server.example.toml to server.toml and adjust it")
    sh.cargo("run", "--", "serve", "-f", "server.toml")
  end }
make.alias("r", "run")

make.recipe { name = "test", desc = "run unit and integration test suites",
  run = function() sh.cargo("test", "--all-targets") end }
make.alias("t", "test")

make.recipe { name = "check", desc = "type-check the crate",
  run = function() sh.cargo("check", "--all-targets") end }

make.recipe { name = "clippy", desc = "lint with warnings denied",
  run = function() sh.cargo("clippy", "--all-targets", "--", "-Dwarnings") end }

make.recipe { name = "fmt", desc = "format Rust sources",
  run = function() sh.cargo("fmt", "--all") end }

make.recipe { name = "fmt-check", desc = "check Rust formatting",
  run = function() sh.cargo("fmt", "--all", "--", "--check") end }

make.recipe { name = "verify", desc = "all local Rust gates",
  deps = { "fmt-check", "check", "test", "clippy" } }
make.alias("v", "verify")
