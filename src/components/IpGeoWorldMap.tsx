import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import { Globe, MapPin, Crosshair, Shield } from 'lucide-react';
import type { IpGeoData } from './IpCalculator';

interface IpGeoWorldMapProps {
  primaryGeo?: IpGeoData | null;
  batchGeos?: IpGeoData[];
  loading?: boolean;
}

let cachedTopology: any = null;

export default function IpGeoWorldMap({ primaryGeo, batchGeos, loading }: IpGeoWorldMapProps) {
  const wrapperRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [topology, setTopology] = useState<any>(cachedTopology);
  const [hoveredPin, setHoveredPin] = useState<IpGeoData | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(800);

  useEffect(() => {
    if (cachedTopology) return;
    let active = true;
    fetch('https://unpkg.com/world-atlas@2.0.2/countries-110m.json')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && active) {
          cachedTopology = data;
          setTopology(data);
        }
      })
      .catch(() => {
        // Fallback: D3 graticule grid still renders coordinates accurately
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!wrapperRef.current) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setContainerWidth(entry.contentRect.width);
        }
      }
    });
    observer.observe(wrapperRef.current);
    setContainerWidth(wrapperRef.current.clientWidth || 800);
    return () => observer.disconnect();
  }, []);

  const publicPins = React.useMemo(() => {
    if (batchGeos && batchGeos.length > 0) {
      return batchGeos.filter((g) => !g.isPrivate && Number.isFinite(g.lat) && Number.isFinite(g.lon));
    }
    if (primaryGeo && !primaryGeo.isPrivate && Number.isFinite(primaryGeo.lat) && Number.isFinite(primaryGeo.lon)) {
      return [primaryGeo];
    }
    return [];
  }, [primaryGeo, batchGeos]);

  useEffect(() => {
    if (!svgRef.current) return;

    const width = Math.max(320, containerWidth);
    const height = Math.min(380, Math.max(260, Math.round(width * 0.44)));

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    const projection = d3
      .geoNaturalEarth1()
      .scale(width / 5.4)
      .translate([width / 2, height / 1.92]);

    const pathGenerator = d3.geoPath().projection(projection) as any;

    const defs = svg.append('defs');
    const radial = defs
      .append('radialGradient')
      .attr('id', 'ip-pin-glow')
      .attr('cx', '50%')
      .attr('cy', '50%')
      .attr('r', '50%');
    radial.append('stop').attr('offset', '0%').attr('stop-color', '#10b981').attr('stop-opacity', 0.65);
    radial.append('stop').attr('offset', '100%').attr('stop-color', '#10b981').attr('stop-opacity', 0);

    const g = svg.append('g');

    // Sphere outline & Ocean background
    g.append('path')
      .datum({ type: 'Sphere' } as any)
      .attr('d', pathGenerator)
      .attr('fill', '#09090b')
      .attr('stroke', '#27272a')
      .attr('stroke-width', 1);

    // Latitude / Longitude graticule grid
    const graticule = d3.geoGraticule10();
    g.append('path')
      .datum(graticule)
      .attr('d', pathGenerator)
      .attr('fill', 'none')
      .attr('stroke', '#27272a')
      .attr('stroke-width', 0.5)
      .attr('stroke-dasharray', '2,2');

    // World landmass polygons
    if (topology?.objects?.countries) {
      const countries = feature(topology, topology.objects.countries) as any;
      g.append('g')
        .selectAll('path')
        .data(countries.features)
        .enter()
        .append('path')
        .attr('d', pathGenerator)
        .attr('fill', '#27272a')
        .attr('stroke', '#3f3f46')
        .attr('stroke-width', 0.55);
    }

    // Draw pins
    publicPins.forEach((pin, idx) => {
      const coords = projection([pin.lon, pin.lat]);
      if (!coords) return;
      const [px, py] = coords;
      const isPrimary = !batchGeos || idx === 0;

      // Subtle crosshair lines for single primary IP pin
      if (!batchGeos) {
        g.append('line')
          .attr('x1', 0)
          .attr('y1', py)
          .attr('x2', width)
          .attr('y2', py)
          .attr('stroke', '#10b981')
          .attr('stroke-width', 0.8)
          .attr('stroke-dasharray', '4,4')
          .attr('opacity', 0.35);

        g.append('line')
          .attr('x1', px)
          .attr('y1', 0)
          .attr('x2', px)
          .attr('y2', height)
          .attr('stroke', '#10b981')
          .attr('stroke-width', 0.8)
          .attr('stroke-dasharray', '4,4')
          .attr('opacity', 0.35);
      }

      const pinGroup = g
        .append('g')
        .attr('transform', `translate(${px}, ${py})`)
        .attr('cursor', 'pointer')
        .on('mouseenter', () => setHoveredPin(pin))
        .on('mouseleave', () => setHoveredPin(null));

      // Glow aura
      pinGroup
        .append('circle')
        .attr('r', isPrimary ? 24 : 16)
        .attr('fill', 'url(#ip-pin-glow)');

      // Pulsing outer ring
      pinGroup
        .append('circle')
        .attr('r', isPrimary ? 10 : 7)
        .attr('fill', 'none')
        .attr('stroke', '#10b981')
        .attr('stroke-width', 1.5)
        .attr('opacity', 0.75)
        .attr('class', 'animate-ping');

      // Map Pin Teardrop Marker
      pinGroup
        .append('path')
        .attr('d', 'M0,0 C-5,-8 -8,-12 -8,-16 A8,8 0 1,1 8,-16 C8,-12 5,-8 0,0 Z')
        .attr('fill', '#10b981')
        .attr('stroke', '#ecfdf5')
        .attr('stroke-width', 1.5)
        .attr('transform', isPrimary ? 'scale(1.15)' : 'scale(0.95)');

      pinGroup
        .append('circle')
        .attr('cx', 0)
        .attr('cy', isPrimary ? -18.4 : -15.2)
        .attr('r', isPrimary ? 3.2 : 2.5)
        .attr('fill', '#052e16');

      // Inline coordinate/location label
      const labelText = `${pin.ip} (${pin.city || pin.countryCode})`;
      const labelGroup = pinGroup.append('g').attr('transform', 'translate(12, -12)');
      const labelWidth = Math.max(96, labelText.length * 6.4 + 14);

      labelGroup
        .append('rect')
        .attr('x', 0)
        .attr('y', -11)
        .attr('width', labelWidth)
        .attr('height', 20)
        .attr('rx', 6)
        .attr('fill', '#09090b')
        .attr('fill-opacity', 0.88)
        .attr('stroke', '#10b981')
        .attr('stroke-opacity', 0.45)
        .attr('stroke-width', 1);

      labelGroup
        .append('text')
        .attr('x', 7)
        .attr('y', 3)
        .attr('fill', '#ecfdf5')
        .attr('font-size', '10px')
        .attr('font-family', 'monospace')
        .attr('font-weight', '600')
        .text(labelText);
    });
  }, [topology, publicPins, containerWidth, batchGeos]);

  const activePin = hoveredPin || publicPins[0] || null;

  return (
    <div className="bg-zinc-950 border border-zinc-800 rounded-3xl overflow-hidden shadow-md">
      {/* Top Map Header Bar */}
      <div className="px-5 py-3.5 border-b border-zinc-800 bg-zinc-900/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-emerald-500/10 text-emerald-400 rounded-xl">
            <Globe size={18} />
          </div>
          <div>
            <h4 className="font-bold text-sm text-zinc-100 flex items-center gap-2">
              Visual Geo-IP World Map
              {loading && (
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 animate-pulse">
                  Locating Pin...
                </span>
              )}
            </h4>
            <p className="text-[11px] text-zinc-400">
              {batchGeos
                ? `Pinning ${publicPins.length} public IPv4 endpoint(s) resolved via Geo-IP lookup`
                : 'Geographic pin projection for the calculated IP address via free Geo-IP API'}
            </p>
          </div>
        </div>

        {activePin && (
          <div className="flex items-center gap-2 text-xs font-mono bg-zinc-950 border border-zinc-800 px-3 py-1.5 rounded-xl">
            <Crosshair size={13} className="text-emerald-400 shrink-0" />
            <span className="text-zinc-300">
              {activePin.lat.toFixed(4)}°, {activePin.lon.toFixed(4)}°
            </span>
            {activePin.provider && (
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                {activePin.provider}
              </span>
            )}
          </div>
        )}
      </div>

      {/* SVG Map Canvas */}
      <div ref={wrapperRef} className="relative w-full bg-zinc-950 flex items-center justify-center min-h-[280px]">
        <svg ref={svgRef} className="block w-full h-auto" />

        {/* Private / Unroutable Overlay */}
        {!loading && primaryGeo?.isPrivate && !batchGeos && (
          <div className="absolute inset-0 bg-zinc-950/75 backdrop-blur-[2px] flex items-center justify-center p-4">
            <div className="max-w-md bg-zinc-900 border border-zinc-700 rounded-2xl p-5 text-center space-y-2 shadow-2xl">
              <div className="w-10 h-10 mx-auto rounded-xl bg-amber-500/10 text-amber-400 flex items-center justify-center">
                <Shield size={20} />
              </div>
              <h5 className="text-sm font-bold text-zinc-100">
                {primaryGeo.country} ({primaryGeo.ip})
              </h5>
              <p className="text-xs text-zinc-400 leading-relaxed">
                This address belongs to a private or reserved IP block and is not routed on the public Internet, so no physical geographic pin exists on the world map. Try a public IP such as <span className="font-mono text-emerald-400">8.8.8.8</span> or <span className="font-mono text-emerald-400">1.1.1.1</span>.
              </p>
            </div>
          </div>
        )}

        {/* Active Pin Callout Badge */}
        {activePin && (
          <div className="absolute bottom-3 left-3 right-3 sm:right-auto sm:max-w-sm bg-zinc-900/90 backdrop-blur-md border border-emerald-500/30 rounded-2xl p-3 text-xs shadow-xl pointer-events-none">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                <MapPin size={15} className="text-emerald-400 shrink-0" />
                <span className="font-mono font-bold text-white truncate">{activePin.ip}</span>
              </div>
              <span className="text-sm shrink-0">{activePin.flag}</span>
            </div>
            <div className="mt-1 text-zinc-300 font-medium truncate">
              {[activePin.city, activePin.region, activePin.country].filter(Boolean).join(', ')}
            </div>
            <div className="mt-0.5 text-[11px] font-mono text-emerald-400 truncate">
              {activePin.isp} ({activePin.asn})
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
