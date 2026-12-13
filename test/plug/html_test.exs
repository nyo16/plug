defmodule Plug.HTMLTest do
  use ExUnit.Case, async: true
  doctest Plug.HTML

  import Plug.HTML, only: [html_escape: 1]

  test "escapes HTML" do
    assert html_escape("<script>") == "&lt;script&gt;"
    assert html_escape("html&company") == "html&amp;company"
    assert html_escape("\"quoted\"") == "&quot;quoted&quot;"
    assert html_escape("html's test") == "html&#39;s test"
  end

  test "escapes HTML to iodata" do
    assert iodata_escape("<script>") == "&lt;script&gt;"
    assert iodata_escape("html&company") == "html&amp;company"
    assert iodata_escape("\"quoted\"") == "&quot;quoted&quot;"
    assert iodata_escape("html's test") == "html&#39;s test"
    assert Plug.HTML.html_escape_to_iodata("") == []
  end

  test "escapes HTML across 7-byte chunk boundaries and non-ASCII bytes" do
    base = "abcdefghijklmnop"

    for pos <- 0..15 do
      prefix = binary_part(base, 0, pos)
      suffix = binary_part(base, pos + 1, 15 - pos)

      for {char, escaped} <- [
            {"<", "&lt;"},
            {">", "&gt;"},
            {"&", "&amp;"},
            {"\"", "&quot;"},
            {"'", "&#39;"}
          ] do
        input = prefix <> char <> suffix
        expected = prefix <> escaped <> suffix
        assert html_escape(input) == expected
        assert iodata_escape(input) == expected
      end

      for clean <- ["!", "#", "%", "(", ";", "=", "?", "é", "🚀"] do
        input = prefix <> clean <> suffix
        assert html_escape(input) == input
        assert iodata_escape(input) == input
      end
    end
  end

  defp iodata_escape(data) do
    data |> Plug.HTML.html_escape_to_iodata() |> IO.iodata_to_binary()
  end
end
