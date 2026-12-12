defmodule Plug.RewriteOn do
  @moduledoc """
  A plug to rewrite the request's host/port/protocol from `x-forwarded-*` headers.

  If your Plug application is behind a proxy that handles HTTPS, you may
  need to tell Plug to parse the proper protocol from the `x-forwarded-*`
  header.

      plug Plug.RewriteOn, [:x_forwarded_host, :x_forwarded_port, :x_forwarded_proto]

  The supported values are:

    * `:x_forwarded_for` - to override the remote IP based on the "x-forwarded-for" header
    * `:x_forwarded_host` - to override the host based on the "x-forwarded-host" header
    * `:x_forwarded_port` - to override the port based on the "x-forwarded-port" header
    * `:x_forwarded_proto` - to override the protocol based on the "x-forwarded-proto" header

  Some HTTPS proxies use nonstandard headers, which can be specified in the list via tuples:

    * `{:remote_ip, header}` - to override the remote IP based on a custom header
    * `{:host, header}` - to override the host based on a custom header
    * `{:port, header}` - to override the port based on a custom header
    * `{:scheme, header}` - to override the protocol based on a custom header

  A tuple representing a Module-Function-Args can also be given as argument
  instead of a list.

  Since rewriting the scheme based on `x-forwarded-*` headers can open up
  security vulnerabilities, only use this plug if:

    * your app is behind a proxy
    * your proxy strips the given `x-forwarded-*` headers from all incoming requests
    * your proxy sets the `x-forwarded-*` headers and sends it to Plug
  """
  @behaviour Plug

  @impl true
  def init({_m, _f, _a} = header), do: header
  def init(header), do: Enum.map(List.wrap(header), &normalize_rewrite/1)

  defp normalize_rewrite(:x_forwarded_for), do: {:remote_ip, "x-forwarded-for"}
  defp normalize_rewrite(:x_forwarded_proto), do: {:scheme, "x-forwarded-proto"}
  defp normalize_rewrite(:x_forwarded_port), do: {:port, "x-forwarded-port"}
  defp normalize_rewrite(:x_forwarded_host), do: {:host, "x-forwarded-host"}
  defp normalize_rewrite(other), do: other

  @impl true
  def call(conn, []), do: conn

  def call(conn, {mod, fun, args}) do
    call(conn, Enum.map(List.wrap(apply(mod, fun, args)), &normalize_rewrite/1))
  end

  def call(%Plug.Conn{req_headers: req_headers} = conn, rewrites) when is_list(rewrites) do
    %{scheme: scheme, port: port, host: host, remote_ip: remote_ip} = conn

    case apply_rewrites(rewrites, req_headers, scheme, port, host, remote_ip, false) do
      :unchanged ->
        conn

      {scheme, port, host, remote_ip} ->
        %{conn | scheme: scheme, port: port, host: host, remote_ip: remote_ip}
    end
  end

  defp apply_rewrites([atom | rest], headers, scheme, port, host, remote_ip, changed?)
       when atom in [:x_forwarded_for, :x_forwarded_proto, :x_forwarded_port, :x_forwarded_host] do
    apply_rewrites(
      [normalize_rewrite(atom) | rest],
      headers,
      scheme,
      port,
      host,
      remote_ip,
      changed?
    )
  end

  defp apply_rewrites([{:host, header} | rest], headers, scheme, port, host, remote_ip, changed?) do
    case find_single_header(headers, header, nil) do
      val when is_binary(val) ->
        apply_rewrites(rest, headers, scheme, port, val, remote_ip, true)

      nil ->
        apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
    end
  end

  defp apply_rewrites([{:port, header} | rest], headers, scheme, port, host, remote_ip, changed?) do
    case find_single_header(headers, header, nil) do
      val when is_binary(val) and byte_size(val) <= 5 ->
        case Integer.parse(val) do
          {parsed, ""} ->
            apply_rewrites(rest, headers, scheme, parsed, host, remote_ip, true)

          _ ->
            apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
        end

      _ ->
        apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
    end
  end

  defp apply_rewrites(
         [{:scheme, header} | rest],
         headers,
         scheme,
         port,
         host,
         remote_ip,
         changed?
       ) do
    case find_single_header(headers, header, nil) do
      val when val in ["https", "wss"] ->
        port = if scheme == :http and port == 80, do: 443, else: port
        apply_rewrites(rest, headers, :https, port, host, remote_ip, true)

      "http" ->
        port = if scheme == :https and port == 443, do: 80, else: port
        apply_rewrites(rest, headers, :http, port, host, remote_ip, true)

      _ ->
        apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
    end
  end

  defp apply_rewrites(
         [{:remote_ip, header} | rest],
         headers,
         scheme,
         port,
         host,
         remote_ip,
         changed?
       ) do
    case find_single_header(headers, header, nil) do
      val when is_binary(val) ->
        client = before_comma(val, val, 0)

        case :inet.parse_address(:binary.bin_to_list(client)) do
          {:ok, parsed} ->
            apply_rewrites(rest, headers, scheme, port, host, parsed, true)

          _ ->
            apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
        end

      nil ->
        apply_rewrites(rest, headers, scheme, port, host, remote_ip, changed?)
    end
  end

  defp apply_rewrites([other | _], _headers, _scheme, _port, _host, _remote_ip, _changed?) do
    raise "unknown rewrite: #{inspect(other)}"
  end

  defp apply_rewrites([], _headers, _scheme, _port, _host, _remote_ip, false), do: :unchanged

  defp apply_rewrites([], _headers, scheme, port, host, remote_ip, true),
    do: {scheme, port, host, remote_ip}

  defp find_single_header([{key, val} | rest], key, nil), do: find_single_header(rest, key, val)
  defp find_single_header([{key, _} | _rest], key, _prev), do: nil
  defp find_single_header([_ | rest], key, found), do: find_single_header(rest, key, found)
  defp find_single_header([], _key, found), do: found

  defp before_comma(<<?,, _::bits>>, orig, len), do: binary_part(orig, 0, len)
  defp before_comma(<<_, rest::bits>>, orig, len), do: before_comma(rest, orig, len + 1)
  defp before_comma(<<>>, orig, _len), do: orig
end
