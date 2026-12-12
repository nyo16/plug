defmodule Plug.Conn.Utils do
  @moduledoc """
  Utilities for working with connection data
  """

  import Bitwise, only: [band: 2, bor: 2]

  @type params :: %{optional(binary) => binary}

  @upper ?A..?Z
  @lower ?a..?z
  @alpha ?0..?9
  @other [?., ?-, ?+, ?_]
  @space [?\s, ?\t]
  @specials ~c|()<>@,;:\\"/[]?={}|

  @doc ~S"""
  Parses media types (with wildcards).

  Type and subtype are case insensitive while the
  sensitiveness of params depends on their keys and
  therefore are not handled by this parser.

  Returns:

    * `{:ok, type, subtype, map_of_params}` if everything goes fine
    * `:error` if the media type isn't valid

  ## Examples

      iex> media_type "text/plain"
      {:ok, "text", "plain", %{}}

      iex> media_type "APPLICATION/vnd.ms-data+XML"
      {:ok, "application", "vnd.ms-data+xml", %{}}

      iex> media_type "application/media_control+xml"
      {:ok, "application", "media_control+xml", %{}}

      iex> media_type "text/*; q=1.0"
      {:ok, "text", "*", %{"q" => "1.0"}}

      iex> media_type "*/*; q=1.0"
      {:ok, "*", "*", %{"q" => "1.0"}}

      iex> media_type "x y"
      :error

      iex> media_type "*/html"
      :error

      iex> media_type "/"
      :error

      iex> media_type "x/y z"
      :error

  """
  @spec media_type(binary) :: {:ok, type :: binary, subtype :: binary, params} | :error
  def media_type("application/json"), do: {:ok, "application", "json", %{}}

  def media_type("application/json; charset=utf-8"),
    do: {:ok, "application", "json", %{"charset" => "utf-8"}}

  def media_type("application/x-www-form-urlencoded"),
    do: {:ok, "application", "x-www-form-urlencoded", %{}}

  def media_type("application/x-www-form-urlencoded; charset=utf-8"),
    do: {:ok, "application", "x-www-form-urlencoded", %{"charset" => "utf-8"}}

  def media_type("text/plain"), do: {:ok, "text", "plain", %{}}
  def media_type("text/html"), do: {:ok, "text", "html", %{}}

  def media_type(binary) when is_binary(binary) do
    mt_start(binary, binary, 0)
  end

  defp mt_start(<<?\r, ?\n, t::binary>>, orig, pos), do: mt_start(t, orig, pos + 2)
  defp mt_start(<<h, t::binary>>, orig, pos) when h in @space, do: mt_start(t, orig, pos + 1)
  defp mt_start(<<"*/*", t::binary>>, _orig, _pos), do: mt_params(t, "*", "*")
  defp mt_start(t, orig, pos), do: mt_first_lower(t, orig, pos, 0)

  defp mt_first_lower(<<h, t::binary>>, orig, start, len)
       when h in @lower or h in @alpha or h == ?-,
       do: mt_first_lower(t, orig, start, len + 1)

  defp mt_first_lower(<<?/, t::binary>>, orig, start, len) when len > 0 do
    mt_wildcard(t, orig, start + len + 1, binary_part(orig, start, len))
  end

  defp mt_first_lower(<<h, t::binary>>, orig, start, len) when h in @upper do
    acc = <<binary_part(orig, start, len)::binary, h + 32>>
    mt_first_upper(t, orig, start + len + 1, acc)
  end

  defp mt_first_lower(_, _orig, _start, _len), do: :error

  defp mt_first_upper(<<?/, t::binary>>, orig, pos, acc) when acc != "" do
    mt_wildcard(t, orig, pos + 1, acc)
  end

  defp mt_first_upper(<<h, t::binary>>, orig, pos, acc) when h in @upper do
    mt_first_upper(t, orig, pos + 1, <<acc::binary, h + 32>>)
  end

  defp mt_first_upper(<<h, t::binary>>, orig, pos, acc)
       when h in @lower or h in @alpha or h == ?- do
    mt_first_upper(t, orig, pos + 1, <<acc::binary, h>>)
  end

  defp mt_first_upper(_, _orig, _pos, _acc), do: :error

  defp mt_wildcard(<<?*, t::binary>>, _orig, _pos, first), do: mt_params(t, first, "*")
  defp mt_wildcard(t, orig, pos, first), do: mt_second_lower(t, orig, pos, 0, first)

  defp mt_second_lower(<<h, t::binary>>, orig, start, len, first)
       when h in @lower or h in @alpha or h in @other,
       do: mt_second_lower(t, orig, start, len + 1, first)

  defp mt_second_lower(<<>>, orig, start, len, first) do
    {:ok, first, binary_part(orig, start, len), %{}}
  end

  defp mt_second_lower(<<?;, t::binary>>, orig, start, len, first) do
    {:ok, first, binary_part(orig, start, len), params(t)}
  end

  defp mt_second_lower(<<h, t::binary>>, orig, start, len, first) when h in @upper do
    acc = <<binary_part(orig, start, len)::binary, h + 32>>
    mt_second_upper(t, acc, first)
  end

  defp mt_second_lower(t, orig, start, len, first) do
    mt_params(t, first, binary_part(orig, start, len))
  end

  defp mt_second_upper(<<h, t::binary>>, acc, first) when h in @upper do
    mt_second_upper(t, <<acc::binary, h + 32>>, first)
  end

  defp mt_second_upper(<<h, t::binary>>, acc, first)
       when h in @lower or h in @alpha or h in @other do
    mt_second_upper(t, <<acc::binary, h>>, first)
  end

  defp mt_second_upper(<<>>, acc, first), do: {:ok, first, acc, %{}}
  defp mt_second_upper(<<?;, t::binary>>, acc, first), do: {:ok, first, acc, params(t)}
  defp mt_second_upper(t, acc, first), do: mt_params(t, first, acc)

  defp mt_params(<<?\r, ?\n, t::binary>>, first, second), do: mt_params(t, first, second)

  defp mt_params(<<h, t::binary>>, first, second) when h in @space,
    do: mt_params(t, first, second)

  defp mt_params(<<>>, first, second), do: {:ok, first, second, %{}}
  defp mt_params(<<?;, t::binary>>, first, second), do: {:ok, first, second, params(t)}
  defp mt_params(_, _first, _second), do: :error

  @doc ~S"""
  Parses content type (without wildcards).

  It is similar to `media_type/1` except wildcards are
  not accepted in the type nor in the subtype.

  ## Examples

      iex> content_type "x-sample/json; charset=utf-8"
      {:ok, "x-sample", "json", %{"charset" => "utf-8"}}

      iex> content_type "x-sample/json  ; charset=utf-8  ; foo=bar"
      {:ok, "x-sample", "json", %{"charset" => "utf-8", "foo" => "bar"}}

      iex> content_type "\r\n text/plain;\r\n charset=utf-8\r\n"
      {:ok, "text", "plain", %{"charset" => "utf-8"}}

      iex> content_type "text/plain"
      {:ok, "text", "plain", %{}}

      iex> content_type "x/*"
      :error

      iex> content_type "*/*"
      :error

      iex> content_type "something"
      :error

  """
  @spec content_type(binary) :: {:ok, type :: binary, subtype :: binary, params} | :error
  def content_type(binary) do
    case media_type(binary) do
      {:ok, _, "*", _} -> :error
      {:ok, _, _, _} = ok -> ok
      :error -> :error
    end
  end

  @doc ~S"""
  Parses headers parameters.

  Keys are case insensitive and downcased,
  invalid key-value pairs are discarded.

  ## Examples

      iex> params("foo=bar")
      %{"foo" => "bar"}

      iex> params("  foo=bar  ")
      %{"foo" => "bar"}

      iex> params("FOO=bar")
      %{"foo" => "bar"}

      iex> params("Foo=bar; baz=BOING")
      %{"foo" => "bar", "baz" => "BOING"}

      iex> params("foo=BAR ; wat")
      %{"foo" => "BAR"}

      iex> params("foo=\"bar\"; baz=\"boing\"")
      %{"foo" => "bar", "baz" => "boing"}

      iex> params("foo=\"bar;\"; baz=\"boing\"")
      %{"foo" => "bar;", "baz" => "boing"}

      iex> params("=")
      %{}

      iex> params(";")
      %{}

      iex> params("foo=")
      %{}

      iex> params(~S[foo="bar\"; baz=bat"; key=value])
      %{"foo" => ~S[bar"; baz=bat], "key" => "value"}

  """
  @spec params(binary) :: params
  def params(t) when is_binary(t) do
    params_next(t, t, 0, %{})
  end

  defp params_next(<<?\r, ?\n, rest::binary>>, orig, pos, acc),
    do: params_next(rest, orig, pos + 2, acc)

  defp params_next(<<h, rest::binary>>, orig, pos, acc) when h in @space or h == ?;,
    do: params_next(rest, orig, pos + 1, acc)

  defp params_next(<<>>, _orig, _pos, acc), do: acc

  defp params_next(rest, orig, pos, acc),
    do: params_key_lower(rest, orig, pos, 0, acc)

  defp params_key_lower(<<?=, rest::binary>>, orig, start, len, acc) when len > 0 do
    key = binary_part(orig, start, len)
    params_val(rest, orig, start + len + 1, key, acc)
  end

  defp params_key_lower(<<?;, rest::binary>>, orig, start, len, acc) do
    params_next(rest, orig, start + len + 1, acc)
  end

  defp params_key_lower(<<?", rest::binary>>, orig, start, len, acc) do
    params_skip_invalid(rest, orig, start + len + 1, true, acc)
  end

  defp params_key_lower(<<h, rest::binary>>, orig, start, len, acc)
       when h in @specials or h in @space or h < 32 or h === 127 do
    params_skip_invalid(rest, orig, start + len + 1, false, acc)
  end

  defp params_key_lower(<<h, rest::binary>>, orig, start, len, acc) when h in @upper do
    key_acc = <<binary_part(orig, start, len)::binary, h + 32>>
    params_key_upper(rest, orig, start + len + 1, key_acc, acc)
  end

  defp params_key_lower(<<_, rest::binary>>, orig, start, len, acc) do
    params_key_lower(rest, orig, start, len + 1, acc)
  end

  defp params_key_lower(<<>>, _orig, _start, _len, acc), do: acc

  defp params_key_upper(<<?=, rest::binary>>, orig, pos, key_acc, acc) do
    params_val(rest, orig, pos + 1, key_acc, acc)
  end

  defp params_key_upper(<<?;, rest::binary>>, orig, pos, _key_acc, acc) do
    params_next(rest, orig, pos + 1, acc)
  end

  defp params_key_upper(<<?", rest::binary>>, orig, pos, _key_acc, acc) do
    params_skip_invalid(rest, orig, pos + 1, true, acc)
  end

  defp params_key_upper(<<h, rest::binary>>, orig, pos, _key_acc, acc)
       when h in @specials or h in @space or h < 32 or h === 127 do
    params_skip_invalid(rest, orig, pos + 1, false, acc)
  end

  defp params_key_upper(<<h, rest::binary>>, orig, pos, key_acc, acc) when h in @upper do
    params_key_upper(rest, orig, pos + 1, <<key_acc::binary, h + 32>>, acc)
  end

  defp params_key_upper(<<h, rest::binary>>, orig, pos, key_acc, acc) do
    params_key_upper(rest, orig, pos + 1, <<key_acc::binary, h>>, acc)
  end

  defp params_key_upper(<<>>, _orig, _pos, _key_acc, acc), do: acc

  defp params_val(<<?", rest::binary>>, orig, pos, key, acc) do
    params_qval_clean(rest, orig, pos + 1, 0, key, acc)
  end

  defp params_val(<<?;, rest::binary>>, orig, pos, _key, acc) do
    params_next(rest, orig, pos + 1, acc)
  end

  defp params_val(<<>>, _orig, _pos, _key, acc), do: acc

  defp params_val(rest, orig, pos, key, acc) do
    params_uval(rest, orig, pos, 0, key, acc)
  end

  defp params_qval_clean(<<?", rest::binary>>, orig, start, len, key, acc) do
    val = binary_part(orig, start, len)
    params_after_val(rest, orig, start + len + 1, key, val, acc)
  end

  defp params_qval_clean(<<?\\, h, rest::binary>>, orig, start, len, key, acc) do
    val_acc = <<binary_part(orig, start, len)::binary, h>>
    params_qval_escaped(rest, orig, start + len + 2, key, val_acc, acc)
  end

  defp params_qval_clean(<<?\\>>, _orig, _start, _len, _key, acc), do: acc

  defp params_qval_clean(<<_, rest::binary>>, orig, start, len, key, acc) do
    params_qval_clean(rest, orig, start, len + 1, key, acc)
  end

  defp params_qval_clean(<<>>, _orig, _start, _len, _key, acc), do: acc

  defp params_qval_escaped(<<?", rest::binary>>, orig, pos, key, val_acc, acc) do
    params_after_val(rest, orig, pos + 1, key, val_acc, acc)
  end

  defp params_qval_escaped(<<?\\, h, rest::binary>>, orig, pos, key, val_acc, acc) do
    params_qval_escaped(rest, orig, pos + 2, key, <<val_acc::binary, h>>, acc)
  end

  defp params_qval_escaped(<<?\\>>, _orig, _pos, _key, _val_acc, acc), do: acc

  defp params_qval_escaped(<<h, rest::binary>>, orig, pos, key, val_acc, acc) do
    params_qval_escaped(rest, orig, pos + 1, key, <<val_acc::binary, h>>, acc)
  end

  defp params_qval_escaped(<<>>, _orig, _pos, _key, _val_acc, acc), do: acc

  defp params_uval(<<?;, rest::binary>>, orig, start, len, key, acc) do
    acc = Map.put_new(acc, key, binary_part(orig, start, len))
    params_next(rest, orig, start + len + 1, acc)
  end

  defp params_uval(<<h, rest::binary>>, orig, start, 0, key, acc) when h in @space do
    params_space_only_val(rest, orig, start + 1, key, acc)
  end

  defp params_uval(<<h, rest::binary>>, orig, start, len, key, acc) when h in @space do
    val = binary_part(orig, start, len)
    params_after_val(rest, orig, start + len + 1, key, val, acc)
  end

  defp params_uval(<<?\r, ?\n, rest::binary>>, orig, start, len, key, acc) do
    val = binary_part(orig, start, len)
    params_after_val(rest, orig, start + len + 2, key, val, acc)
  end

  defp params_uval(<<?", rest::binary>>, orig, start, len, _key, acc) do
    params_skip_invalid(rest, orig, start + len + 1, true, acc)
  end

  defp params_uval(<<h, rest::binary>>, orig, start, len, _key, acc)
       when h in @specials or h < 32 or h === 127 do
    params_skip_invalid(rest, orig, start + len + 1, false, acc)
  end

  defp params_uval(<<_, rest::binary>>, orig, start, len, key, acc) do
    params_uval(rest, orig, start, len + 1, key, acc)
  end

  defp params_uval(<<>>, orig, start, len, key, acc) do
    Map.put_new(acc, key, binary_part(orig, start, len))
  end

  defp params_space_only_val(<<h, rest::binary>>, orig, pos, key, acc) when h in @space,
    do: params_space_only_val(rest, orig, pos + 1, key, acc)

  defp params_space_only_val(<<?\r, ?\n, rest::binary>>, orig, pos, key, acc),
    do: params_after_val(rest, orig, pos + 2, key, "", acc)

  defp params_space_only_val(<<?;, rest::binary>>, orig, pos, _key, acc),
    do: params_next(rest, orig, pos + 1, acc)

  defp params_space_only_val(<<>>, _orig, _pos, _key, acc), do: acc

  defp params_space_only_val(<<?", rest::binary>>, orig, pos, _key, acc),
    do: params_skip_invalid(rest, orig, pos + 1, true, acc)

  defp params_space_only_val(<<_, rest::binary>>, orig, pos, _key, acc),
    do: params_skip_invalid(rest, orig, pos + 1, false, acc)

  defp params_after_val(<<?\r, ?\n, rest::binary>>, orig, pos, key, val, acc),
    do: params_after_val(rest, orig, pos + 2, key, val, acc)

  defp params_after_val(<<h, rest::binary>>, orig, pos, key, val, acc) when h in @space,
    do: params_after_val(rest, orig, pos + 1, key, val, acc)

  defp params_after_val(<<?;, rest::binary>>, orig, pos, key, val, acc) do
    params_next(rest, orig, pos + 1, Map.put_new(acc, key, val))
  end

  defp params_after_val(<<>>, _orig, _pos, key, val, acc) do
    Map.put_new(acc, key, val)
  end

  defp params_after_val(<<?", rest::binary>>, orig, pos, _key, _val, acc) do
    params_skip_invalid(rest, orig, pos + 1, true, acc)
  end

  defp params_after_val(<<_, rest::binary>>, orig, pos, _key, _val, acc) do
    params_skip_invalid(rest, orig, pos + 1, false, acc)
  end

  defp params_skip_invalid(<<?\\, _, rest::binary>>, orig, pos, true, acc) do
    params_skip_invalid(rest, orig, pos + 2, true, acc)
  end

  defp params_skip_invalid(<<?", rest::binary>>, orig, pos, quoted?, acc) do
    params_skip_invalid(rest, orig, pos + 1, not quoted?, acc)
  end

  defp params_skip_invalid(<<?;, rest::binary>>, orig, pos, false, acc) do
    params_next(rest, orig, pos + 1, acc)
  end

  defp params_skip_invalid(<<_, rest::binary>>, orig, pos, quoted?, acc) do
    params_skip_invalid(rest, orig, pos + 1, quoted?, acc)
  end

  defp params_skip_invalid(<<>>, _orig, _pos, _quoted?, acc), do: acc

  @doc ~S"""
  Parses a value as defined in [RFC-1341](http://www.w3.org/Protocols/rfc1341/4_Content-Type.html).

  For convenience, trims whitespace at the end of the token.
  Returns `false` if the token is invalid.

  ## Examples

      iex> token("foo")
      "foo"

      iex> token("foo-bar")
      "foo-bar"

      iex> token("<foo>")
      false

      iex> token(~s["<foo>"])
      "<foo>"

      iex> token(~S["<f\oo>\"<b\ar>"])
      "<foo>\"<bar>"

      iex> token(~s["])
      false

      iex> token("foo  ")
      "foo"

      iex> token("foo bar")
      false

      iex> token("")
      false

      iex> token(" ")
      ""

  """
  @spec token(binary) :: binary | false
  def token(<<?", quoted::binary>>), do: quoted_token_clean(quoted, quoted, 0)
  def token(token) when is_binary(token), do: unquoted_token(token, token, 0)

  defp quoted_token_clean(<<?", t::binary>>, orig, len),
    do: only_spaces?(t) and binary_part(orig, 0, len)

  defp quoted_token_clean(<<?\\, h, t::binary>>, orig, len),
    do: quoted_token_escaped(t, <<binary_part(orig, 0, len)::binary, h>>)

  defp quoted_token_clean(<<?\\>>, _orig, _len), do: false
  defp quoted_token_clean(<<_, t::binary>>, orig, len), do: quoted_token_clean(t, orig, len + 1)
  defp quoted_token_clean(<<>>, _orig, _len), do: false

  defp quoted_token_escaped(<<?", t::binary>>, acc), do: only_spaces?(t) and acc

  defp quoted_token_escaped(<<?\\, h, t::binary>>, acc),
    do: quoted_token_escaped(t, <<acc::binary, h>>)

  defp quoted_token_escaped(<<?\\>>, _acc), do: false

  defp quoted_token_escaped(<<h, t::binary>>, acc),
    do: quoted_token_escaped(t, <<acc::binary, h>>)

  defp quoted_token_escaped(<<>>, _acc), do: false

  defp unquoted_token(<<?\r, ?\n, t::binary>>, token, len),
    do: only_spaces?(t) and binary_part(token, 0, len)

  defp unquoted_token(<<h, t::binary>>, token, len) when h in @space,
    do: only_spaces?(t) and binary_part(token, 0, len)

  defp unquoted_token(<<h, _::binary>>, _token, _len) when h in @specials or h < 32 or h === 127,
    do: false

  defp unquoted_token(<<_, t::binary>>, token, len),
    do: unquoted_token(t, token, len + 1)

  defp unquoted_token(<<>>, token, len), do: len != 0 and token

  defp only_spaces?(<<?\r, ?\n, t::binary>>), do: only_spaces?(t)
  defp only_spaces?(<<h, t::binary>>) when h in @space, do: only_spaces?(t)
  defp only_spaces?(<<>>), do: true
  defp only_spaces?(_), do: false

  @doc """
  Parses a comma-separated list of header values.

  ## Examples

      iex> list("foo, bar")
      ["foo", "bar"]

      iex> list("foobar")
      ["foobar"]

      iex> list("")
      []

      iex> list("empties, , are,, filtered")
      ["empties", "are", "filtered"]

      iex> list("whitespace , , ,,   is   ,definitely,optional")
      ["whitespace", "is", "definitely", "optional"]

  """
  @spec list(binary) :: [binary]
  def list(binary) when is_binary(binary) do
    list_skip(binary, binary, 0, [])
  end

  defp list_skip(<<?\r, ?\n, t::binary>>, orig, pos, acc),
    do: list_skip(t, orig, pos + 2, acc)

  defp list_skip(<<h, t::binary>>, orig, pos, acc) when h in @space or h == ?,,
    do: list_skip(t, orig, pos + 1, acc)

  defp list_skip(<<>>, _orig, _pos, acc),
    do: :lists.reverse(acc)

  defp list_skip(t, orig, pos, acc),
    do: list_elem(t, orig, pos, 0, 0, acc)

  defp list_elem(<<?,, t::binary>>, orig, start, len, ws, acc) do
    elem = binary_part(orig, start, len - ws)
    list_skip(t, orig, start + len + 1, [elem | acc])
  end

  defp list_elem(<<h, t::binary>>, orig, start, len, ws, acc) when h in @space do
    list_elem(t, orig, start, len + 1, ws + 1, acc)
  end

  defp list_elem(<<_, t::binary>>, orig, start, len, _ws, acc) do
    list_elem(t, orig, start, len + 1, 0, acc)
  end

  defp list_elem(<<>>, orig, start, len, ws, acc) do
    elem = binary_part(orig, start, len - ws)
    :lists.reverse([elem | acc])
  end

  # 56-bit SWAR guard: all 7 bytes are ASCII (< 128)
  defguardp ascii_swar?(w)
            when band(w, 0x80808080808080) == 0

  @doc """
  Validates the given binary is valid UTF-8.
  """
  @spec validate_utf8!(binary, module, binary) :: :ok | no_return
  def validate_utf8!(binary, exception, context)

  def validate_utf8!(<<binary::binary>>, exception, context) do
    do_validate_utf8_swar2!(binary, exception, context)
  end

  defp do_validate_utf8_swar2!(<<w1::56, w2::56, rest::bits>>, exception, context)
       when band(bor(w1, w2), 0x80808080808080) == 0 do
    do_validate_utf8_swar2!(rest, exception, context)
  end

  defp do_validate_utf8_swar2!(rest, exception, context) do
    do_validate_utf8_swar1!(rest, exception, context)
  end

  defp do_validate_utf8_swar1!(<<w::56, b, rest::bits>>, exception, context)
       when b <= 127 and ascii_swar?(w) do
    do_validate_utf8_swar1!(rest, exception, context)
  end

  defp do_validate_utf8_swar1!(rest, exception, context) do
    do_validate_utf8_rest!(rest, exception, context)
  end

  defp do_validate_utf8_rest!(<<b, rest::bits>>, exception, context) when b <= 127 do
    do_validate_utf8_rest!(rest, exception, context)
  end

  defp do_validate_utf8_rest!(<<>>, _exception, _context) do
    :ok
  end

  defp do_validate_utf8_rest!(rest, exception, context) do
    case :unicode.characters_to_binary(rest) do
      binary when is_binary(binary) ->
        :ok

      {:error, _, <<byte, _::bits>>} ->
        raise exception, "invalid UTF-8 on #{context}, got byte #{byte}"

      {:incomplete, _, <<byte, _::bits>>} ->
        raise exception, "invalid UTF-8 on #{context}, got byte #{byte}"
    end
  end
end
