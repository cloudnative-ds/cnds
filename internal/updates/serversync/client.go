// Package serversync is a faithful Go client for the Microsoft server-to-server update synchronization protocol (MS-WSUSSS)
// [MS-WSUSSS]: it authenticates with and mirrors update metadata from the official Microsoft upstream update
// server (https://sws.update.microsoft.com), the same protocol Windows uses to sync updates to sync. It is the "internet
// zone" half of the CNDS airgap design: the Syncer pulls the catalog + content here and deposits them in an S3
// transit bucket, which the airgapped update server then reads.
//
// Ported from Microsoft's reference update-server-server-sync (UpstreamServerClient/ClientAuthenticator, MIT),
// reimplemented as hand-rolled SOAP over net/http (no WCF): GetAuthConfig -> GetAuthorizationCookie (DSS auth)
// -> GetCookie -> GetConfigData -> GetRevisionIdList -> GetUpdateData.
package serversync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// DefaultUpstreamURI is the official Microsoft upstream update server root.
const DefaultUpstreamURI = "https://sws.update.microsoft.com"

// Data-contract namespaces (confirmed live against sws.update.microsoft.com).
const (
	// nsSD is the message/data-contract namespace for the ServerSync web service bodies (confirmed live: the
	// GetCookie/GetConfigData/... wrappers and the AuthorizationCookie type are all in this short namespace,
	// not .../Server/ServerSyncWebService).
	nsSD      = "http://www.microsoft.com/SoftwareDistribution"
	nsDssAuth = "http://www.microsoft.com/SoftwareDistribution/Server/DssAuthWebService"

	actGetAuthConfig          = "http://www.microsoft.com/SoftwareDistribution/GetAuthConfig"
	actGetAuthorizationCookie = "http://www.microsoft.com/SoftwareDistribution/Server/DssAuthWebService/GetAuthorizationCookie"
	actGetCookie              = "http://www.microsoft.com/SoftwareDistribution/GetCookie"
	actGetConfigData          = "http://www.microsoft.com/SoftwareDistribution/GetConfigData"
	actGetRevisionIdList      = "http://www.microsoft.com/SoftwareDistribution/GetRevisionIdList"
	actGetUpdateData          = "http://www.microsoft.com/SoftwareDistribution/GetUpdateData"

	protocolVersion = "1.7"
)

// Client talks MS-WSUSSS to an upstream update server.
type Client struct {
	root      string // upstream root, e.g. https://sws.update.microsoft.com
	http      *http.Client
	cookie    *Cookie // the session cookie obtained by Authenticate
	accountID string
}

// Cookie is the session access cookie returned by GetCookie (opaque, time-limited). The fields are kept as the
// raw wire strings (Expiration as the server's timestamp, EncryptedData as base64) so the cookie round-trips
// verbatim into later requests; Expires parses Expiration for convenience.
type Cookie struct {
	Expiration    string // raw server timestamp, echoed verbatim
	EncryptedData string // base64, echoed verbatim
}

// Expires parses the cookie expiration, or the zero time if unparseable.
func (c *Cookie) Expires() time.Time {
	t, _ := time.Parse(time.RFC3339, c.Expiration)
	return t
}

// authorizationCookie is the DSS authorization cookie (step 2 of the handshake). CookieData is the base64 wire
// string, passed verbatim into GetCookie (encoding/xml does not base64 a []byte, so a string avoids a double
// encode).
type authorizationCookie struct {
	PlugInID   string
	CookieData string
}

// NewClient builds a client for the upstream root. caFile, when set, is a PEM bundle trusted for the upstream
// TLS (the Microsoft PKI root "Microsoft Root CA 2011" is not in the default Linux trust); empty uses the
// system roots. accountID identifies this downstream server to the upstream (any GUID; all accounts are allowed).
func NewClient(root, caFile, accountID string) (*Client, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("ca bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca bundle %s: no certificates", caFile)
		}
		tlsConf.RootCAs = pool
	}
	if accountID == "" {
		accountID = newGUID() // the upstream requires a GUID; a non-GUID is rejected (InvalidParameters)
	}
	return &Client{
		root:      root,
		accountID: accountID,
		http: &http.Client{
			Timeout:   120 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConf},
		},
	}, nil
}

func (c *Client) serverSyncURL() string {
	return c.root + "/ServerSyncWebService/ServerSyncWebService.asmx"
}

// soapCall posts a SOAP 1.1 request (inner body XML) to serviceURL with the given WS-Addressing action, and
// returns the raw response body. A SOAP Fault or non-200 is returned as an error.
func (c *Client) soapCall(ctx context.Context, serviceURL, action, innerBody string) ([]byte, error) {
	env := `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` + innerBody + `</s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serviceURL, bytes.NewReader([]byte(env)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+action+`"`)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		if f := extractFault(body); f != "" {
			return nil, fmt.Errorf("%s: SOAP fault: %s", action, f)
		}
		return nil, fmt.Errorf("%s: HTTP %d: %s", action, resp.StatusCode, truncate(string(body), 300))
	}
	return body, nil
}

// soapCallStream is soapCall for large responses: it returns the response body as a stream so the caller can
// decode it with an xml.Decoder instead of buffering the whole (potentially 100+ MB) SOAP envelope in memory.
// The caller must Close the returned reader. On a non-200 it reads + closes the body itself and returns the fault.
func (c *Client) soapCallStream(ctx context.Context, serviceURL, action, innerBody string) (io.ReadCloser, error) {
	env := `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` + innerBody + `</s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serviceURL, bytes.NewReader([]byte(env)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+action+`"`)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if f := extractFault(body); f != "" {
			return nil, fmt.Errorf("%s: SOAP fault: %s", action, f)
		}
		return nil, fmt.Errorf("%s: HTTP %d: %s", action, resp.StatusCode, truncate(string(body), 300))
	}
	return resp.Body, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func extractFault(body []byte) string {
	var env struct {
		Fault struct {
			Code   string `xml:"faultcode"`
			String string `xml:"faultstring"`
		} `xml:"Body>Fault"`
	}
	if xml.Unmarshal(body, &env) == nil && (env.Fault.Code != "" || env.Fault.String != "") {
		return env.Fault.Code + " " + env.Fault.String
	}
	return ""
}

// authPlugin is one supported authentication method advertised by GetAuthConfig.
type authPlugin struct {
	PlugInID   string
	ServiceURL string
}

// getAuthConfig returns the upstream's advertised authentication plugins (DSS auth service URL).
func (c *Client) getAuthConfig(ctx context.Context) ([]authPlugin, error) {
	body, err := c.soapCall(ctx, c.serverSyncURL(), actGetAuthConfig,
		`<GetAuthConfig xmlns="`+nsSD+`"/>`)
	if err != nil {
		return nil, err
	}
	var env struct {
		Plugins []struct {
			PlugInID   string `xml:"PlugInID"`
			ServiceURL string `xml:"ServiceUrl"`
		} `xml:"Body>GetAuthConfigResponse>GetAuthConfigResult>AuthInfo>AuthPlugInInfo"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("GetAuthConfig decode: %w", err)
	}
	out := make([]authPlugin, 0, len(env.Plugins))
	for _, p := range env.Plugins {
		out = append(out, authPlugin{PlugInID: p.PlugInID, ServiceURL: p.ServiceURL})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("GetAuthConfig: no auth plugins")
	}
	return out, nil
}

// getAuthorizationCookie performs step 2: obtain a DSS authorization cookie from the auth service.
func (c *Client) getAuthorizationCookie(ctx context.Context, dssServiceURL string) (*authorizationCookie, error) {
	inner := `<GetAuthorizationCookie xmlns="` + nsDssAuth + `">` +
		`<accountName>` + c.accountID + `</accountName>` +
		`<accountGuid>` + c.accountID + `</accountGuid>` +
		`</GetAuthorizationCookie>`
	body, err := c.soapCall(ctx, dssServiceURL, actGetAuthorizationCookie, inner)
	if err != nil {
		return nil, err
	}
	var env struct {
		PlugInID   string `xml:"Body>GetAuthorizationCookieResponse>GetAuthorizationCookieResult>PlugInId"`
		CookieData string `xml:"Body>GetAuthorizationCookieResponse>GetAuthorizationCookieResult>CookieData"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("GetAuthorizationCookie decode: %w", err)
	}
	if env.CookieData == "" {
		return nil, fmt.Errorf("GetAuthorizationCookie: empty cookie")
	}
	return &authorizationCookie{PlugInID: env.PlugInID, CookieData: strings.TrimSpace(env.CookieData)}, nil
}

// getCookie performs step 3: exchange the authorization cookie for a session access cookie.
func (c *Client) getCookie(ctx context.Context, auth *authorizationCookie) (*Cookie, error) {
	// DataContract serialization is element-order sensitive (alphabetical): CookieData before PlugInId, and
	// authCookies/oldCookie/protocolVersion in that order.
	inner := `<GetCookie xmlns="` + nsSD + `">` +
		`<authCookies><AuthorizationCookie>` +
		`<CookieData>` + auth.CookieData + `</CookieData>` +
		`<PlugInId>` + xmlEscape(auth.PlugInID) + `</PlugInId>` +
		`</AuthorizationCookie></authCookies>` +
		`<oldCookie i:nil="true" xmlns:i="http://www.w3.org/2001/XMLSchema-instance"/>` +
		`<protocolVersion>` + protocolVersion + `</protocolVersion>` +
		`</GetCookie>`
	body, err := c.soapCall(ctx, c.serverSyncURL(), actGetCookie, inner)
	if err != nil {
		return nil, err
	}
	var env struct {
		Expiration    string `xml:"Body>GetCookieResponse>GetCookieResult>Expiration"`
		EncryptedData string `xml:"Body>GetCookieResponse>GetCookieResult>EncryptedData"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("GetCookie decode: %w", err)
	}
	if env.EncryptedData == "" {
		return nil, fmt.Errorf("GetCookie: empty cookie")
	}
	return &Cookie{Expiration: strings.TrimSpace(env.Expiration), EncryptedData: strings.TrimSpace(env.EncryptedData)}, nil
}

// cookieXML serializes the session cookie for a request body. Confirmed live: the Cookie type is serialized in
// declaration order — Expiration before EncryptedData (the upstream's deserializer is strict about this).
func (c *Client) cookieXML() string {
	return `<cookie><Expiration>` + c.cookie.Expiration + `</Expiration>` +
		`<EncryptedData>` + c.cookie.EncryptedData + `</EncryptedData></cookie>`
}

// ServerConfig is the subset of the upstream ServerSyncConfigData the Syncer needs: the GetUpdateData batch cap.
type ServerConfig struct {
	MaxUpdatesPerRequest int
}

// GetConfigData retrieves the upstream server sync configuration (notably the GetUpdateData batch limit).
func (c *Client) GetConfigData(ctx context.Context) (*ServerConfig, error) {
	// Confirmed live: cookie before configAnchor (declaration order).
	inner := `<GetConfigData xmlns="` + nsSD + `" xmlns:i="http://www.w3.org/2001/XMLSchema-instance">` +
		c.cookieXML() + `<configAnchor i:nil="true"/></GetConfigData>`
	body, err := c.soapCall(ctx, c.serverSyncURL(), actGetConfigData, inner)
	if err != nil {
		return nil, err
	}
	var env struct {
		Max int `xml:"Body>GetConfigDataResponse>GetConfigDataResult>MaxNumberOfUpdatesPerRequest"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("GetConfigData decode: %w", err)
	}
	if env.Max <= 0 {
		env.Max = 50 // conservative default if the server omits it
	}
	return &ServerConfig{MaxUpdatesPerRequest: env.Max}, nil
}

// RevisionRef identifies one update revision in the upstream catalog.
type RevisionRef struct {
	ID             string `xml:"UpdateID"`
	RevisionNumber int    `xml:"RevisionNumber"`
}

// RevisionList is one page of GetRevisionIdList: the new revisions since the anchor, and the next anchor.
type RevisionList struct {
	Anchor    string
	Revisions []RevisionRef
	Truncated bool
}

// GetRevisionIdList returns the revision IDs. With getConfig true it returns the CATEGORY revisions (products,
// classifications, detectoids); with getConfig false and categories/classifications set it returns the matching
// UPDATE revisions. oldAnchor enables delta sync (empty for a full sync).
func (c *Client) GetRevisionIdList(ctx context.Context, getConfig bool, categories, classifications []string, oldAnchor string) (*RevisionList, error) {
	// ServerSyncFilter in declaration order (the ones we set): Anchor, GetConfig, then Categories,
	// Classifications.
	var fb strings.Builder
	if oldAnchor != "" {
		fb.WriteString(`<Anchor>` + xmlEscape(oldAnchor) + `</Anchor>`)
	}
	fb.WriteString(`<GetConfig>` + boolStr(getConfig) + `</GetConfig>`)
	fb.WriteString(`<Get63LanguageOnly>false</Get63LanguageOnly>`)
	writeIDAndDeltas(&fb, "Categories", categories)
	writeIDAndDeltas(&fb, "Classifications", classifications)

	// GetRevisionIdListRequestBody members alphabetical: cookie, filter.
	inner := `<GetRevisionIdList xmlns="` + nsSD + `">` + c.cookieXML() +
		`<filter>` + fb.String() + `</filter></GetRevisionIdList>`
	body, err := c.soapCall(ctx, c.serverSyncURL(), actGetRevisionIdList, inner)
	if err != nil {
		return nil, err
	}
	var env struct {
		Anchor    string        `xml:"Body>GetRevisionIdListResponse>GetRevisionIdListResult>Anchor"`
		Truncated bool          `xml:"Body>GetRevisionIdListResponse>GetRevisionIdListResult>Truncated"`
		Revisions []RevisionRef `xml:"Body>GetRevisionIdListResponse>GetRevisionIdListResult>NewRevisions>UpdateIdentity"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("GetRevisionIdList decode: %w", err)
	}
	return &RevisionList{Anchor: env.Anchor, Revisions: env.Revisions, Truncated: env.Truncated}, nil
}

// GetAllRevisions pages through GetRevisionIdList until the server stops setting Truncated, accumulating the whole
// delta and returning the FINAL anchor (so the next run resumes after everything fetched here, not mid-delta). A
// large delta (e.g. a broad selection, or a first full sync) thus completes in ONE run instead of one page per
// run. Capped, and guards against a non-advancing anchor, so a misbehaving server can't loop forever.
func (c *Client) GetAllRevisions(ctx context.Context, getConfig bool, categories, classifications []string, anchor string) (*RevisionList, error) {
	var all []RevisionRef
	cur := anchor
	for range 4096 {
		rl, err := c.GetRevisionIdList(ctx, getConfig, categories, classifications, cur)
		if err != nil {
			return nil, err
		}
		all = append(all, rl.Revisions...)
		if !rl.Truncated {
			return &RevisionList{Anchor: rl.Anchor, Revisions: all}, nil
		}
		if rl.Anchor == "" || rl.Anchor == cur {
			return nil, fmt.Errorf("GetRevisionIdList: truncated but anchor did not advance (server not converging)")
		}
		cur = rl.Anchor
	}
	return nil, fmt.Errorf("GetRevisionIdList: too many truncated pages")
}

// UpdateMeta is one update's metadata as returned by GetUpdateData: its identity and the raw <Update> XML blob
// (the same metadata update-server serves to clients).
type UpdateMeta struct {
	ID             string
	RevisionNumber int
	XML            string
}

// FileURL maps a file (by its SHA1 digest, base64) to its Microsoft CDN download URL.
type FileURL struct {
	DigestB64 string
	MUUrl     string
}

// StreamUpdateData fetches the metadata + file URLs for a batch of revisions (cap: ServerConfig
// MaxUpdatesPerRequest) and decodes the response ELEMENT BY ELEMENT, calling onMeta once per update as soon as
// it is decoded (its large <Update> XML is decompressed, handed over, then released — never does the whole
// batch sit in memory at once). The small file-URL entries are collected and returned after the stream. This is
// what makes the mirror's memory constant per update regardless of batch size: the caller handles an update's
// metadata during the stream and resolves its content from the returned URLs afterwards (the URLs arrive after
// the updates in the response, so content cannot be streamed during this pass).
//
// The XML blob may arrive plain (XmlUpdateBlob) or gzip+base64 (XmlUpdateBlobCompressed). Matching updates to
// their files is by digest, per [MS-WSUSSS], not by position.
func (c *Client) StreamUpdateData(ctx context.Context, refs []RevisionRef, onMeta func(UpdateMeta) error) ([]FileURL, error) {
	var ids strings.Builder
	for _, r := range refs {
		ids.WriteString(`<UpdateIdentity><UpdateID>` + xmlEscape(r.ID) + `</UpdateID>` +
			`<RevisionNumber>` + fmt.Sprintf("%d", r.RevisionNumber) + `</RevisionNumber></UpdateIdentity>`)
	}
	// Body members in declaration order: cookie, updateIds.
	inner := `<GetUpdateData xmlns="` + nsSD + `">` + c.cookieXML() +
		`<updateIds>` + ids.String() + `</updateIds></GetUpdateData>`
	body, err := c.soapCallStream(ctx, c.serverSyncURL(), actGetUpdateData, inner)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return decodeUpdateDataStream(body, onMeta)
}

// decodeUpdateDataStream is the streaming decoder of a GetUpdateData SOAP body: it pulls one element at a time,
// invokes onMeta per <ServerSyncUpdateData> (decompressing its blob) as it is read, and collects the small
// <ServerSyncUrlData> entries. DecodeElement consumes exactly one element's subtree, so at most one update's
// XML is in memory at once — independent of how many updates the batch holds.
func decodeUpdateDataStream(body io.Reader, onMeta func(UpdateMeta) error) ([]FileURL, error) {
	var urls []FileURL
	dec := xml.NewDecoder(body)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("GetUpdateData decode: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "ServerSyncUpdateData":
			var u struct {
				ID             string `xml:"Id>UpdateID"`
				RevisionNumber int    `xml:"Id>RevisionNumber"`
				XML            string `xml:"XmlUpdateBlob"`
				XMLCompressed  string `xml:"XmlUpdateBlobCompressed"`
			}
			if err := dec.DecodeElement(&u, &se); err != nil {
				return nil, fmt.Errorf("GetUpdateData decode update: %w", err)
			}
			x := u.XML
			if x == "" && u.XMLCompressed != "" {
				d, derr := decompressBlob(u.XMLCompressed)
				if derr != nil {
					return nil, fmt.Errorf("update %s: decompress: %w", u.ID, derr)
				}
				x = d
			}
			if err := onMeta(UpdateMeta{ID: u.ID, RevisionNumber: u.RevisionNumber, XML: x}); err != nil {
				return nil, err
			}
		case "ServerSyncUrlData":
			var f struct {
				FileDigest string `xml:"FileDigest"`
				MUUrl      string `xml:"MUUrl"`
			}
			if err := dec.DecodeElement(&f, &se); err != nil {
				return nil, fmt.Errorf("GetUpdateData decode url: %w", err)
			}
			urls = append(urls, FileURL{DigestB64: strings.TrimSpace(f.FileDigest), MUUrl: f.MUUrl})
		}
	}
	return urls, nil
}

// GetUpdateData is the buffered form of StreamUpdateData: it collects the whole batch into slices. Kept for
// callers/tests that want the batch materialized; the mirror uses StreamUpdateData for constant memory.
func (c *Client) GetUpdateData(ctx context.Context, refs []RevisionRef) ([]UpdateMeta, []FileURL, error) {
	var metas []UpdateMeta
	urls, err := c.StreamUpdateData(ctx, refs, func(m UpdateMeta) error {
		metas = append(metas, m)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return metas, urls, nil
}

// Authenticate runs the full handshake (GetAuthConfig -> GetAuthorizationCookie -> GetCookie) and caches the
// session cookie for subsequent metadata calls.
func (c *Client) Authenticate(ctx context.Context) (*Cookie, error) {
	plugins, err := c.getAuthConfig(ctx)
	if err != nil {
		return nil, err
	}
	dssURL := c.root + "/" + plugins[0].ServiceURL
	auth, err := c.getAuthorizationCookie(ctx, dssURL)
	if err != nil {
		return nil, err
	}
	cookie, err := c.getCookie(ctx, auth)
	if err != nil {
		return nil, err
	}
	c.cookie = cookie
	return cookie, nil
}
