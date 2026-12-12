defmodule Plug.HTML do
  @moduledoc """
  Conveniences for generating HTML.
  """

  import Bitwise, only: [band: 2, bor: 2, bxor: 2]

  # 56-bit SWAR: all 7 bytes are ASCII (< 128) and none is ?", ?&, ?', ?<, ?>.
  defguardp no_html_swar?(w)
            when band(
                   bor(
                     bor(
                       bor(w, bxor(w, 0x22222222222222) - 0x01010101010101),
                       bor(
                         bxor(w, 0x26262626262626) - 0x01010101010101,
                         bxor(w, 0x27272727272727) - 0x01010101010101
                       )
                     ),
                     bor(
                       bxor(w, 0x3C3C3C3C3C3C3C) - 0x01010101010101,
                       bxor(w, 0x3E3E3E3E3E3E3E) - 0x01010101010101
                     )
                   ),
                   0x80808080808080
                 ) == 0

  escapes = [
    {?<, "&lt;"},
    {?>, "&gt;"},
    {?&, "&amp;"},
    {?", "&quot;"},
    {?', "&#39;"}
  ]

  @doc ~S"""
  Escapes the given HTML to string.

      iex> Plug.HTML.html_escape("foo")
      "foo"

      iex> Plug.HTML.html_escape("<foo>")
      "&lt;foo&gt;"

      iex> Plug.HTML.html_escape("quotes: \" & \'")
      "quotes: &quot; &amp; &#39;"
  """
  @spec html_escape(String.t()) :: String.t()
  def html_escape(data) when is_binary(data) do
    case clean_len(data, 0) do
      :clean -> data
      {0, rest} -> escape_dirty(rest, data, 0, 0, "")
      {len, rest} -> escape_dirty(rest, data, len, 0, binary_part(data, 0, len))
    end
  end

  defp clean_len(<<w::56, rest::bits>>, len) when no_html_swar?(w),
    do: clean_len(rest, len + 7)

  defp clean_len(<<h, _::bits>> = rest, len) when h in [?<, ?>, ?&, ?", ?'],
    do: {len, rest}

  defp clean_len(<<_, rest::bits>>, len),
    do: clean_len(rest, len + 1)

  defp clean_len(<<>>, _len),
    do: :clean

  for {match, insert} <- escapes do
    defp escape_dirty(<<unquote(match), rest::bits>>, original, skip, 0, acc) do
      escape_dirty(rest, original, skip + 1, 0, <<acc::binary, unquote(insert)>>)
    end

    defp escape_dirty(<<unquote(match), rest::bits>>, original, skip, len, acc) do
      part = binary_part(original, skip, len)

      escape_dirty(
        rest,
        original,
        skip + len + 1,
        0,
        <<acc::binary, part::binary, unquote(insert)>>
      )
    end
  end

  defp escape_dirty(<<_char, rest::bits>>, original, skip, len, acc) do
    escape_dirty(rest, original, skip, len + 1, acc)
  end

  defp escape_dirty(<<>>, _original, _skip, 0, acc) do
    acc
  end

  defp escape_dirty(<<>>, original, skip, len, acc) do
    <<acc::binary, binary_part(original, skip, len)::binary>>
  end

  @doc ~S"""
  Escapes the given HTML to iodata.

      iex> Plug.HTML.html_escape_to_iodata("foo")
      "foo"

      iex> Plug.HTML.html_escape_to_iodata("<foo>")
      [[[] | "&lt;"], "foo" | "&gt;"]

      iex> Plug.HTML.html_escape_to_iodata("quotes: \" & \'")
      [[[[], "quotes: " | "&quot;"], " " | "&amp;"], " " | "&#39;"]

  """
  @spec html_escape_to_iodata(String.t()) :: iodata
  def html_escape_to_iodata(""), do: []

  def html_escape_to_iodata(data) when is_binary(data) do
    case clean_len(data, 0) do
      :clean -> data
      {0, rest} -> to_iodata(rest, 0, data, [])
      {len, rest} -> to_iodata(rest, 0, data, [], len)
    end
  end

  for {match, insert} <- escapes do
    defp to_iodata(<<unquote(match), rest::bits>>, skip, original, acc) do
      to_iodata(rest, skip + 1, original, [acc | unquote(insert)])
    end
  end

  defp to_iodata(<<_char, rest::bits>>, skip, original, acc) do
    to_iodata(rest, skip, original, acc, 1)
  end

  defp to_iodata(<<>>, _skip, _original, acc) do
    acc
  end

  for {match, insert} <- escapes do
    defp to_iodata(<<unquote(match), rest::bits>>, skip, original, acc, len) do
      part = binary_part(original, skip, len)
      to_iodata(rest, skip + len + 1, original, [acc, part | unquote(insert)])
    end
  end

  defp to_iodata(<<_char, rest::bits>>, skip, original, acc, len) do
    to_iodata(rest, skip, original, acc, len + 1)
  end

  defp to_iodata(<<>>, skip, original, acc, len) do
    [acc | binary_part(original, skip, len)]
  end
end
