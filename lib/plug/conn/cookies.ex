defmodule Plug.Conn.Cookies do
  @moduledoc """
  Conveniences for encoding and decoding cookies.
  """

  import Bitwise, only: [band: 2, bnot: 1, bor: 2, bxor: 2]

  @doc false
  def sign_or_encrypt(%Plug.Conn{} = conn, key, value, opts) do
    {sign?, opts} = Keyword.pop(opts, :sign, false)
    {encrypt?, opts} = Keyword.pop(opts, :encrypt, false)

    case {sign?, encrypt?} do
      {true, true} ->
        raise ArgumentError,
              ":encrypt automatically implies :sign. Please pass only one or the other"

      {true, false} ->
        {Plug.Crypto.sign(conn.secret_key_base, key <> "_cookie", value, max_age(opts)), opts}

      {false, true} ->
        {Plug.Crypto.encrypt(conn.secret_key_base, key <> "_cookie", value, max_age(opts)), opts}

      {false, false} when is_binary(value) ->
        {value, opts}

      {false, false} ->
        raise ArgumentError, "cookie value must be a binary unless the cookie is signed/encrypted"
    end
  end

  defp max_age(opts) do
    max_age = Keyword.get(opts, :max_age) || 86400
    [keys: Plug.Keys, max_age: max_age]
  end

  @doc """
  Decodes the given cookies as given in either a request or response header.

  If a cookie is invalid, it is automatically discarded from the result.

  ## Examples

      iex> decode("key1=value1;key2=value2")
      %{"key1" => "value1", "key2" => "value2"}

  """
  def decode(""), do: %{}

  def decode(cookie) when is_binary(cookie) do
    case decode_kv(cookie, cookie, 0, []) do
      [] -> %{}
      [{key, value}] -> %{key => value}
      list -> Map.new(list)
    end
  end

  defp decode_kv(<<h, t::bits>>, cookie, pos, acc) when h in [?\s, ?\t, ?;],
    do: decode_kv(t, cookie, pos + 1, acc)

  defp decode_kv(<<h, t::bits>>, cookie, pos, acc) when h in [?\r, ?\n, ?\v, ?\f, ?=],
    do: skip_until_cc(t, cookie, pos + 1, acc)

  defp decode_kv(<<_, t::bits>>, cookie, pos, acc), do: decode_key(t, cookie, pos, 1, acc)
  defp decode_kv(<<>>, _cookie, _pos, acc), do: acc

  # 56-bit SWAR: all 7 bytes are in 33..127 and none is ?; (0x3B) or ?= (0x3D).
  defp decode_key(<<w::56, t::bits>>, cookie, pos, len, acc)
       when band(
              bor(
                bor(w, w - 0x21212121212121),
                bor(
                  bxor(w, 0x3B3B3B3B3B3B3B) - 0x01010101010101,
                  bxor(w, 0x3D3D3D3D3D3D3D) - 0x01010101010101
                )
              ),
              0x80808080808080
            ) == 0,
       do: decode_key(t, cookie, pos, len + 7, acc)

  defp decode_key(<<?=, t::bits>>, cookie, pos, len, acc) do
    key = binary_part(cookie, pos, len)
    decode_value(t, cookie, pos + len + 1, 0, 0, key, acc)
  end

  defp decode_key(<<?;, t::bits>>, cookie, pos, len, acc),
    do: decode_kv(t, cookie, pos + len + 1, acc)

  defp decode_key(<<h, t::bits>>, cookie, pos, len, acc)
       when h in [?\s, ?\t, ?\r, ?\n, ?\v, ?\f],
       do: skip_until_cc(t, cookie, pos + len + 1, acc)

  defp decode_key(<<_, t::bits>>, cookie, pos, len, acc),
    do: decode_key(t, cookie, pos, len + 1, acc)

  defp decode_key(<<>>, _cookie, _pos, _len, acc), do: acc

  # 56-bit SWAR: all 7 bytes are in 33..127 and none is ?; (0x3B).
  defp decode_value(<<w::56, t::bits>>, cookie, pos, len, _spaces, key, acc)
       when band(
              bor(
                bor(w, w - 0x21212121212121),
                bxor(w, 0x3B3B3B3B3B3B3B) - 0x01010101010101
              ),
              0x80808080808080
            ) == 0,
       do: decode_value(t, cookie, pos, len + 7, 0, key, acc)

  defp decode_value(<<?;, t::bits>>, cookie, pos, len, spaces, key, acc) do
    value = binary_part(cookie, pos, len - spaces)
    decode_kv(t, cookie, pos + len + 1, [{key, value} | acc])
  end

  defp decode_value(<<?\s, t::bits>>, cookie, pos, len, spaces, key, acc) do
    decode_value(t, cookie, pos, len + 1, spaces + 1, key, acc)
  end

  defp decode_value(<<h, t::bits>>, cookie, pos, len, _spaces, _key, acc)
       when h in [?\t, ?\r, ?\n, ?\v, ?\f],
       do: skip_until_cc(t, cookie, pos + len + 1, acc)

  defp decode_value(<<_, t::bits>>, cookie, pos, len, _spaces, key, acc) do
    decode_value(t, cookie, pos, len + 1, 0, key, acc)
  end

  defp decode_value(<<>>, cookie, pos, len, spaces, key, acc) do
    value = binary_part(cookie, pos, len - spaces)
    [{key, value} | acc]
  end

  defp skip_until_cc(<<?;, t::bits>>, cookie, pos, acc), do: decode_kv(t, cookie, pos + 1, acc)

  defp skip_until_cc(<<_, t::bits>>, cookie, pos, acc),
    do: skip_until_cc(t, cookie, pos + 1, acc)

  defp skip_until_cc(<<>>, _cookie, _pos, acc), do: acc

  @doc ~S"""
  Encodes the given cookies as expected in a response header.

  Raises if the cookie key, value, path, domain, or same-site option contains
  semicolon (`;`). It does not validate against control feed (`\r`), newline
  (`\n`), or null (`\x00`) characters as this is expected to be done by the
  caller when the cookie is added as a header.

  ## Examples

      iex> encode("key1", %{value: "value1"})
      "key1=value1; path=/; HttpOnly"

      iex> encode("key1", %{value: "value1", secure: true, path: "/example", http_only: false})
      "key1=value1; path=/example; secure"
  """
  def encode(key, opts \\ %{})

  def encode(key, %{value: value} = opts) when map_size(opts) == 1 do
    key = validate_cookie_field!("key", to_bin(key))
    value = validate_cookie_field!("value", to_bin(value))
    <<key::binary, ?=, value::binary, "; path=/; HttpOnly">>
  end

  def encode(key, %{value: value, secure: true} = opts) when map_size(opts) == 2 do
    key = validate_cookie_field!("key", to_bin(key))
    value = validate_cookie_field!("value", to_bin(value))
    <<key::binary, ?=, value::binary, "; path=/; secure; HttpOnly">>
  end

  def encode(key, opts) when is_map(opts) do
    key = validate_cookie_field!("key", to_bin(key))
    value = validate_cookie_field!("value", to_bin(Map.get(opts, :value)))

    path =
      case opts do
        %{path: path} -> validate_cookie_field!("path", to_bin(path))
        %{} -> "/"
      end

    acc = [key, ?=, value, "; path=", path]

    acc =
      case opts do
        %{domain: domain} when domain not in [nil, false] ->
          [acc, "; domain=", validate_cookie_field!("domain", to_bin(domain))]

        %{} ->
          acc
      end

    acc =
      case opts do
        %{max_age: max_age} when max_age not in [nil, false] ->
          [acc | encode_max_age(max_age, opts)]

        %{} ->
          acc
      end

    acc =
      case opts do
        %{secure: secure} when secure not in [nil, false] -> [acc | "; secure"]
        %{} -> acc
      end

    acc =
      case opts do
        %{http_only: http_only} when http_only in [nil, false] -> acc
        %{} -> [acc | "; HttpOnly"]
      end

    acc =
      case opts do
        %{same_site: same_site} when same_site not in [nil, false] ->
          [acc | encode_same_site(same_site)]

        %{} ->
          acc
      end

    acc =
      case opts do
        %{extra: extra} when extra not in [nil, false] -> [acc, "; ", extra]
        %{} -> acc
      end

    IO.iodata_to_binary(acc)
  end

  @compile {:inline, to_bin: 1}
  defp to_bin(bin) when is_binary(bin), do: bin
  defp to_bin(nil), do: ""
  defp to_bin(other), do: to_string(other)

  defp encode_max_age(max_age, opts) do
    time = Map.get(opts, :universal_time) || :calendar.universal_time()
    time = add_seconds(time, max_age)
    ["; expires=", rfc2822(time), "; max-age=", Integer.to_string(max_age)]
  end

  defp encode_same_site(value) when is_binary(value),
    do: ["; SameSite=", validate_cookie_field!("same_site", value)]

  defp validate_cookie_field!(field, value) do
    if no_semicolon?(value) do
      value
    else
      raise ArgumentError,
            "cookie #{field} contains semicolon (;): " <> inspect(value)
    end
  end

  # 56-bit SWAR (Mycroft zero-byte check): true if none of the 7 bytes is ?; (0x3B).
  defp no_semicolon?(<<w::56, t::bits>>)
       when band(
              band(
                bxor(w, 0x3B3B3B3B3B3B3B) - 0x01010101010101,
                bnot(bxor(w, 0x3B3B3B3B3B3B3B))
              ),
              0x80808080808080
            ) == 0,
       do: no_semicolon?(t)

  defp no_semicolon?(<<?;, _::bits>>), do: false
  defp no_semicolon?(<<_, t::bits>>), do: no_semicolon?(t)
  defp no_semicolon?(<<>>), do: true

  defp rfc2822({{year, month, day} = date, {hour, minute, second}})
       when year in 1000..9999 do
    # Sat, 17 Apr 2010 14:00:00 GMT
    weekday = weekday_name(:calendar.day_of_the_week(date))
    month_str = month_name(month)

    <<
      weekday::binary-size(3),
      ", ",
      ?0 + div(day, 10),
      ?0 + rem(day, 10),
      ?\s,
      month_str::binary-size(3),
      ?\s,
      ?0 + div(year, 1000),
      ?0 + rem(div(year, 100), 10),
      ?0 + rem(div(year, 10), 10),
      ?0 + rem(year, 10),
      ?\s,
      ?0 + div(hour, 10),
      ?0 + rem(hour, 10),
      ?:,
      ?0 + div(minute, 10),
      ?0 + rem(minute, 10),
      ?:,
      ?0 + div(second, 10),
      ?0 + rem(second, 10),
      " GMT"
    >>
  end

  defp rfc2822({{year, month, day} = date, {hour, minute, second}}) do
    weekday = weekday_name(:calendar.day_of_the_week(date))
    month_str = month_name(month)

    <<
      weekday::binary-size(3),
      ", ",
      ?0 + div(day, 10),
      ?0 + rem(day, 10),
      ?\s,
      month_str::binary-size(3),
      ?\s,
      Integer.to_string(year)::binary,
      ?\s,
      ?0 + div(hour, 10),
      ?0 + rem(hour, 10),
      ?:,
      ?0 + div(minute, 10),
      ?0 + rem(minute, 10),
      ?:,
      ?0 + div(second, 10),
      ?0 + rem(second, 10),
      " GMT"
    >>
  end

  defp weekday_name(1), do: "Mon"
  defp weekday_name(2), do: "Tue"
  defp weekday_name(3), do: "Wed"
  defp weekday_name(4), do: "Thu"
  defp weekday_name(5), do: "Fri"
  defp weekday_name(6), do: "Sat"
  defp weekday_name(7), do: "Sun"

  defp month_name(1), do: "Jan"
  defp month_name(2), do: "Feb"
  defp month_name(3), do: "Mar"
  defp month_name(4), do: "Apr"
  defp month_name(5), do: "May"
  defp month_name(6), do: "Jun"
  defp month_name(7), do: "Jul"
  defp month_name(8), do: "Aug"
  defp month_name(9), do: "Sep"
  defp month_name(10), do: "Oct"
  defp month_name(11), do: "Nov"
  defp month_name(12), do: "Dec"

  defp add_seconds(time, seconds_to_add) do
    time_seconds = :calendar.datetime_to_gregorian_seconds(time)
    :calendar.gregorian_seconds_to_datetime(time_seconds + seconds_to_add)
  end
end
